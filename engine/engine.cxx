/* This is free software; you can redistribute it and/or modify it under
 * the terms of the GNU General Public License, version 2 or later.
 */
#include <config.h>

#include <winsock2.h>
#include <windows.h>

#include <atomic>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include <core/Exception.h>
#include <core/Region.h>
#include <core/Timer.h>
#include <core/string.h>
#include <core/time.h>
#include <network/TcpSocket.h>
#include <rdr/FdInStream.h>
#include <rdr/FdOutStream.h>
#include <rfb/CConnection.h>
#include <rfb/CSecurity.h>
#include <rfb/Exception.h>
#include <rfb/PixelBuffer.h>
#include <rfb/ScreenSet.h>
#include <rfb/Security.h>
#include <rfb/encodings.h>
#include <rfb/screenTypes.h>

#include "AudioOutput.h"
#include "dvnc_engine.h"

static const rfb::PixelFormat rgba(32, 24, false, true, 255, 255, 255, 0, 8, 16);
static const rfb::PixelFormat colours256(8, 8, false, true, 7, 7, 3, 5, 2, 0);
static const rfb::PixelFormat colours64(8, 6, false, true, 3, 3, 3, 4, 2, 0);

static std::string sha256(const uint8_t* data, size_t length)
{
  uint8_t digest[32];
  if (gnutls_hash_fast(GNUTLS_DIG_SHA256, data, length, digest) < 0)
    throw std::runtime_error("Could not fingerprint the server's identity");
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (uint8_t b : digest) {
    out += hex[b >> 4];
    out += hex[b & 15];
  }
  return out;
}

static void wipe(std::vector<char>& secret)
{
  SecureZeroMemory(secret.data(), secret.size());
}

class Connection : public rfb::CConnection
{
public:
  Connection(network::Socket* socket, const char* serverId, bool audio,
             dvnc_picture initial, const dvnc_callbacks& callbacks)
    : sock(socket), cb(callbacks), picture(initial)
  {
    supportsLocalCursor = true;
    supportsCursorPosition = false;
    supportsDesktopResize = true;
    supportsLEDState = true;
#ifdef HAVE_AUDIO
    if (audio) {
      speaker.reset(AudioOutput::create());
      supportsAudio = speaker != nullptr;
    }
#else
    (void)audio;
#endif
    setShared(true);
    setCompressLevel(picture.compress);
    setQualityLevel(picture.quality == -2 ? 8 : picture.quality);
    noJpeg.setParam(picture.quality == -1);
    setServerName(serverId);
    setStreams(&sock->inStream(), &sock->outStream());
    initialiseProtocol();
  }

  bool ready() { return state() == RFBSTATE_NORMAL; }

  void applyPicture(dvnc_picture p)
  {
    picture = p;
    setCompressLevel(p.compress);
    updatePicture();
    refreshFramebuffer();
  }

  void offerClipboard(const std::string& text)
  {
    outgoing = text;
    announceClipboard(!text.empty());
  }

  void resizeRemote(int width, int height)
  {
    if (!server.supportsSetDesktopSize || width < 64 || height < 64)
      return;
    if (width == server.width() && height == server.height())
      return;
    rfb::ScreenSet layout = server.screenLayout();
    if (layout.num_screens() == 0)
      layout.add_screen(rfb::Screen());
    while (layout.num_screens() > 1)
      layout.remove_screen((++layout.begin())->id);
    layout.begin()->dimensions.setXYWH(0, 0, width, height);
    requestScreenLayout(width, height, layout);
  }

  void snapshot(dvnc_stats& s)
  {
    s.bytes_in = sock->inStream().pos();
    s.updates = updates;
    s.pixels = pixels;
    s.line_bps = lineBps;
    s.width = server.width();
    s.height = server.height();
    s.can_resize = server.supportsSetDesktopSize;
    strncpy(s.encoding, encoding < 0 ? "" : rfb::encodingName(encoding),
            sizeof(s.encoding) - 1);
  }

private:
  void getUserPasswd(std::string* user, std::string* password) override
  {
    std::vector<char> name(1024, 0), pass(4096, 0);
    const int ok = cb.credentials(cb.user, user != nullptr, isSecure(),
                                  name.data(), name.size(), pass.data(), pass.size());
    if (ok) {
      if (user)
        *user = name.data();
      *password = pass.data();
    }
    wipe(pass);
    if (!ok)
      throw rfb::auth_cancelled();
  }

  bool verifyCertificate(unsigned int status, const uint8_t* der, size_t length) override
  {
    // Self-signed certificates are normal on a Pi, so these problems turn
    // into a question about the fingerprint. Anything else is refused.
    const unsigned askable =
      GNUTLS_CERT_INVALID | GNUTLS_CERT_SIGNER_NOT_FOUND | GNUTLS_CERT_SIGNER_NOT_CA |
      GNUTLS_CERT_NOT_ACTIVATED | GNUTLS_CERT_EXPIRED |
      GNUTLS_CERT_INSECURE_ALGORITHM | GNUTLS_CERT_UNEXPECTED_OWNER;
    if (status & ~askable)
      throw std::runtime_error("The server's certificate is not valid");

    std::string details;
    gnutls_x509_crt_t crt;
    if (gnutls_x509_crt_init(&crt) == GNUTLS_E_SUCCESS) {
      gnutls_datum_t datum = {const_cast<uint8_t*>(der), (unsigned)length}, text;
      if (gnutls_x509_crt_import(crt, &datum, GNUTLS_X509_FMT_DER) == GNUTLS_E_SUCCESS &&
          gnutls_x509_crt_print(crt, GNUTLS_CRT_PRINT_ONELINE, &text) == GNUTLS_E_SUCCESS) {
        details = (const char*)text.data;
        gnutls_free(text.data);
      }
      gnutls_x509_crt_deinit(crt);
    }
    return cb.identity(cb.user, DVNC_ID_CERTIFICATE, sha256(der, length).c_str(),
                       details.c_str());
  }

  bool verifyHostKey(const uint8_t* key, size_t length, const char* fingerprint) override
  {
    return cb.identity(cb.user, DVNC_ID_HOST_KEY, sha256(key, length).c_str(), fingerprint);
  }

  void initDone() override
  {
    setFramebuffer(new rfb::ManagedPixelBuffer(rgba, server.width(), server.height()));
    setPreferredEncoding(rfb::encodingTight);
    updatePicture();
    cb.resized(cb.user, server.width(), server.height());
    cb.connected(cb.user, server.name(), rfb::secTypeName(csecurity->getType()), isSecure());
  }

  void resizeFramebuffer() override
  {
    // setFramebuffer() carries over the pixels that still fit
    setFramebuffer(new rfb::ManagedPixelBuffer(rgba, server.width(), server.height()));
    damage.clear();
    cb.resized(cb.user, server.width(), server.height());
    damage.assign_union(core::Region({0, 0, server.width(), server.height()}));
  }

  void setName(const char* name) override
  {
    CConnection::setName(name);
    cb.name(cb.user, name);
  }

  void bell() override { cb.bell(cb.user); }

  void framebufferUpdateStart() override
  {
    CConnection::framebufferUpdateStart();
    gettimeofday(&started, nullptr);
    startPos = sock->inStream().pos();
  }

  bool dataRect(const core::Rect& r, int enc) override
  {
    if (!CConnection::dataRect(r, enc))
      return false;
    if (enc != rfb::encodingCopyRect)
      encoding = enc;
    pixels += r.area();
    damage.assign_union(core::Region(r));
    return true;
  }

  void framebufferUpdateEnd() override
  {
    CConnection::framebufferUpdateEnd(); // waits for the decoder threads
    updates++;
    measureLine();

    damage.assign_intersect(core::Region(getFramebuffer()->getRect()));
    std::vector<core::Rect> rects;
    damage.get_rects(&rects);
    damage.clear();
    if (!rects.empty()) {
      std::vector<dvnc_rect> out;
      for (const core::Rect& r : rects)
        out.push_back({r.tl.x, r.tl.y, r.width(), r.height()});
      int stride;
      const uint8_t* data = getFramebuffer()->getBuffer(getFramebuffer()->getRect(), &stride);
      cb.frame(cb.user, data, stride * 4, getFramebuffer()->width(),
               getFramebuffer()->height(), out.data(), (int)out.size());
    }
    if (picture.quality == -2)
      updatePicture();
  }

  void setCursor(int width, int height, const core::Point& hotspot,
                 const uint8_t* data) override
  {
    CConnection::setCursor(width, height, hotspot, data);
    cb.cursor(cb.user, width, height, hotspot.x, hotspot.y, data);
  }

  void setCursorPos(const core::Point&) override {}

  void setLEDState(unsigned int state) override
  {
    CConnection::setLEDState(state);
    cb.leds(cb.user, state);
  }

  void handleClipboardRequest() override { sendClipboardData(outgoing.c_str()); }

  void handleClipboardAnnounce(bool available) override
  {
    if (available)
      requestClipboard();
  }

  void handleClipboardData(const char* data) override { cb.clipboard(cb.user, data); }

  void handleAudioBegin() override { if (speaker) speaker->start(); }
  void handleAudioEnd() override { if (speaker) speaker->stop(); }
  void handleAudioData(const uint8_t* data, size_t length) override
  {
    if (speaker) speaker->play(data, length);
  }

  void measureLine()
  {
    timeval now;
    gettimeofday(&now, nullptr);
    uint64_t us = (now.tv_sec - started.tv_sec) * 1000000LL + now.tv_usec - started.tv_usec;
    if (us == 0)
      us = 1;
    const uint64_t bps = (sock->inStream().pos() - startPos) * 8 * 1000000ULL / us;
    // Slower updates say more about the line, up to a fifth of the estimate
    const uint64_t weight = us > 200000 ? 200000 : us;
    lineBps = (lineBps * (1000000 - weight) + bps * weight) / 1000000;
  }

  void updatePicture()
  {
    int quality = picture.quality;
    if (quality == -2)
      quality = lineBps > 16000000 ? 8 : 6;
    // Lossless also has to stop offering the standalone JPEG encoding
    noJpeg.setParam(quality == -1);
    if (quality != getQualityLevel())
      setQualityLevel(quality);
    const rfb::PixelFormat& pf =
      picture.colour == 2 ? colours64 : picture.colour == 1 ? colours256 : rgba;
    if (pf != server.pf())
      setPF(pf);
  }

  network::Socket* sock;
  dvnc_callbacks cb;
  dvnc_picture picture;
  std::unique_ptr<AudioOutput> speaker;
  std::string outgoing;
  core::Region damage;
  timeval started = {};
  size_t startPos = 0;
  uint64_t updates = 0, pixels = 0, lineBps = 20000000;
  int encoding = -1;
};

typedef std::function<void(Connection&)> Command;

struct dvnc_session
{
  std::thread thread;
  std::mutex mutex;
  std::deque<Command> commands;
  dvnc_stats stats = {};
  std::atomic<bool> stopping{false};
  std::promise<void> settled;      // the connection has taken its security list
  SOCKET waker = INVALID_SOCKET;   // a loopback datagram socket sending to itself
  dvnc_callbacks cb = {};

  ~dvnc_session()
  {
    if (waker != INVALID_SOCKET)
      closesocket(waker);
  }

  void openWaker()
  {
    waker = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in self = {};
    self.sin_family = AF_INET;
    self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(self);
    u_long nonblocking = 1;
    if (waker == INVALID_SOCKET || bind(waker, (sockaddr*)&self, sizeof(self)) ||
        getsockname(waker, (sockaddr*)&self, &size) ||
        ::connect(waker, (sockaddr*)&self, sizeof(self)) ||
        ioctlsocket(waker, FIONBIO, &nonblocking))
      throw core::socket_error("Could not prepare the session", WSAGetLastError());
  }

  void wake() { send(waker, "", 1, 0); }

  void post(Command command)
  {
    {
      std::lock_guard<std::mutex> lock(mutex);
      commands.push_back(std::move(command));
    }
    wake();
  }

  void drain(Connection& cc)
  {
    std::deque<Command> work;
    {
      std::lock_guard<std::mutex> lock(mutex);
      if (!cc.ready())
        return;
      work.swap(commands);
    }
    for (Command& command : work)
      command(cc);
  }

  void publish(Connection& cc)
  {
    dvnc_stats fresh = {};
    cc.snapshot(fresh);
    std::lock_guard<std::mutex> lock(mutex);
    stats = fresh;
  }

  void pump(Connection& cc, network::Socket& sock)
  {
    const SOCKET fd = sock.getFd();
    while (!stopping) {
      drain(cc);
      publish(cc);

      const int ms = core::Timer::checkTimeouts();
      timeval timeout = {ms / 1000, (ms % 1000) * 1000};
      fd_set reads, writes, errors;
      FD_ZERO(&reads);
      FD_ZERO(&writes);
      FD_ZERO(&errors);
      FD_SET(fd, &reads);
      FD_SET(fd, &errors);
      FD_SET(waker, &reads);
      if (sock.outStream().hasBufferedData())
        FD_SET(fd, &writes);
      if (select(0, &reads, &writes, &errors, ms < 0 ? nullptr : &timeout) == SOCKET_ERROR)
        throw core::socket_error("The connection failed", WSAGetLastError());

      if (FD_ISSET(waker, &reads)) {
        char sink[64];
        while (recv(waker, sink, sizeof(sink), 0) > 0) {}
      }
      if (FD_ISSET(fd, &writes))
        sock.outStream().flush();
      if (FD_ISSET(fd, &reads) || FD_ISSET(fd, &errors)) {
        cc.getOutStream()->cork(true);
        while (!stopping && cc.processMsg()) {
          // Input must not wait behind a long run of screen updates
          cc.getOutStream()->cork(false);
          drain(cc);
          publish(cc);
          cc.getOutStream()->cork(true);
        }
        cc.getOutStream()->cork(false);
      }
    }
  }

  void run(SOCKET fd, std::string server, bool audio, dvnc_picture picture)
  {
    int reason = DVNC_CLOSED_LOCAL;
    std::string message;
    bool up = false, told = false;
    try {
      network::TcpSocket sock((int)fd);
      {
        Connection cc(&sock, server.c_str(), audio, picture, cb);
        told = true;
        settled.set_value();
        try {
          pump(cc, sock);
        } catch (...) {
          up = cc.ready();
          throw;
        }
        cc.close();
      }
      sock.shutdownWrite();
      // Give the server a moment to hang up first
      timeval begin;
      gettimeofday(&begin, nullptr);
      try {
        while (core::msSince(&begin) < 250) {
          sock.inStream().skip(sock.inStream().avail());
          if (!sock.inStream().hasData(1))
            Sleep(10);
        }
      } catch (std::exception&) {
      }
    } catch (rdr::end_of_stream&) {
      reason = DVNC_CLOSED_REMOTE;
      message = up ? "The connection was closed by the other side"
                   : "The server hung up before the session started";
    } catch (rfb::auth_cancelled&) {
      reason = DVNC_CLOSED_CANCELLED;
    } catch (rfb::auth_error& e) {
      reason = DVNC_CLOSED_AUTH;
      message = e.what();
    } catch (core::socket_error& e) {
      reason = DVNC_CLOSED_REMOTE;
      message = e.what();
    } catch (std::exception& e) {
      reason = DVNC_CLOSED_ERROR;
      message = e.what();
    }
    if (!told)
      settled.set_value();
    if (stopping)
      reason = DVNC_CLOSED_LOCAL;
    cb.closed(cb.user, reason, message.c_str());
  }
};

extern "C" {

dvnc_session* dvnc_open(uintptr_t socket, const char* server_name, const char* security_types,
                        int audio, dvnc_picture picture, dvnc_callbacks callbacks)
{
  static std::once_flag once;
  std::call_once(once, [] { network::initSockets(); });

  // The list is shared by the whole process, so sessions are started one at a
  // time and each has its own copy before the next one may change it
  static std::mutex opening;
  std::lock_guard<std::mutex> lock(opening);
  static const std::string all = core::Configuration::getParam("SecurityTypes")->getValueStr();
  if (!core::Configuration::setParam("SecurityTypes", security_types ? security_types : all.c_str()))
    return nullptr;

  std::unique_ptr<dvnc_session> s(new dvnc_session);
  s->cb = callbacks;
  try {
    s->openWaker();
  } catch (std::exception&) {
    return nullptr;
  }
  dvnc_session* raw = s.get();
  s->thread = std::thread([raw, socket, name = std::string(server_name), audio, picture] {
    raw->run((SOCKET)socket, name, audio != 0, picture);
  });
  s->settled.get_future().wait();
  return s.release();
}

void dvnc_close(dvnc_session* s)
{
  if (!s)
    return;
  s->stopping = true;
  s->wake();
  s->thread.join();
  delete s;
}

void dvnc_pointer(dvnc_session* s, int x, int y, unsigned buttons)
{
  s->post([=](Connection& cc) { cc.sendPointerEvent({x, y}, (uint16_t)buttons); });
}

void dvnc_key(dvnc_session* s, int system_code, uint32_t key_code, uint32_t keysym, int down)
{
  s->post([=](Connection& cc) {
    if (down)
      cc.sendKeyPress(system_code, key_code, keysym);
    else
      cc.sendKeyRelease(system_code);
  });
}

void dvnc_release_keys(dvnc_session* s)
{
  s->post([](Connection& cc) { cc.releaseAllKeys(); });
}

void dvnc_offer_clipboard(dvnc_session* s, const char* utf8)
{
  s->post([text = std::string(utf8)](Connection& cc) { cc.offerClipboard(text); });
}

void dvnc_set_picture(dvnc_session* s, dvnc_picture picture)
{
  s->post([=](Connection& cc) { cc.applyPicture(picture); });
}

void dvnc_resize_remote(dvnc_session* s, int width, int height)
{
  s->post([=](Connection& cc) { cc.resizeRemote(width, height); });
}

void dvnc_refresh(dvnc_session* s)
{
  s->post([](Connection& cc) { cc.refreshFramebuffer(); });
}

void dvnc_get_stats(dvnc_session* s, dvnc_stats* out)
{
  std::lock_guard<std::mutex> lock(s->mutex);
  *out = s->stats;
}

}
