/* A pretend Raspberry Pi desktop for tests and for trying the app.
 * Usage: dvnc_testserver PORT SECURITY_TYPES KEY_DIR [fps]
 * Sign-in: pi / raspberry. Listens on this computer only. */
#include <config.h>

#include <winsock2.h>
#include <windows.h>

#include <stdio.h>
#include <string.h>
#include <list>
#include <string>

#include <core/Configuration.h>
#include <core/Logger_stdio.h>
#include <core/LogWriter.h>
#include <core/Region.h>
#include <core/Timer.h>
#include <network/TcpSocket.h>
#include <rdr/FdOutStream.h>
#include <rfb/PixelBuffer.h>
#include <rfb/SDesktop.h>
#include <rfb/ScreenSet.h>
#include <rfb/VNCServerST.h>
#include <rfb/WinPasswdValidator.h>
#include <rfb/obfuscate.h>

// Replaces the Windows account check from rfbserver
bool rfb::WinPasswdValidator::validateInternal(SConnection*, const char* username,
                                               const char* password, std::string& msg)
{
  if (!strcmp(username, "pi") && !strcmp(password, "raspberry"))
    return true;
  msg = "Wrong user name or password";
  return false;
}

static const rfb::PixelFormat bgrx(32, 24, false, true, 255, 255, 255, 16, 8, 0);

class Desktop : public rfb::SDesktop, public core::Timer::Callback
{
public:
  Desktop(int fps) : timer(this), period(1000 / fps) { allocate(1280, 720); }

  void init(rfb::VNCServer* vs) override { server = vs; }
  void start() override { server->setPixelBuffer(pb); timer.start(period); }
  void stop() override { timer.stop(); server->setPixelBuffer(nullptr); }
  void queryConnection(rfb::SConnection* c) override { server->approveConnection(c, true, ""); }
  void terminate() override {}

  unsigned int setScreenLayout(int w, int h, const rfb::ScreenSet& layout) override
  {
    printf("resize %d %d\n", w, h);
    rfb::ManagedPixelBuffer* old = pb;
    allocate(w, h);
    server->setPixelBuffer(pb, layout);
    delete old;
    return rfb::resultSuccess;
  }

  void keyEvent(uint32_t sym, uint32_t code, bool down) override
  {
    printf("key 0x%x 0x%x %d\n", sym, code, down);
    if (down && sym == 0xff1b) server->bell();
  }

  void pointerEvent(const core::Point& p, uint16_t mask) override
  {
    if (mask != buttons) printf("pointer %d %d %u\n", p.x, p.y, mask);
    buttons = mask;
    if (mask & 1) {
      core::Rect dot(p.x - 3, p.y - 3, p.x + 4, p.y + 4);
      dot = dot.intersect(pb->getRect());
      fill(dot, 0xffffff);
      server->add_changed(core::Region(dot));
    }
  }

  void handleClipboardAnnounce(bool available) override { if (available) server->requestClipboard(); }
  void handleClipboardData(const char* text) override
  {
    printf("clipboard %s\n", text);
    reply = std::string("pi:") + text;
    server->announceClipboard(true);
  }
  void handleClipboardRequest() override { server->sendClipboardData(reply.c_str()); }

  void handleTimeout(core::Timer* t) override
  {
    t->repeat();
    tick++;
    const int w = pb->width(), h = pb->height();
    // A moving gradient block, like a video playing in a window
    core::Rect video(w / 2, h / 4, w / 2 + w / 3, h / 4 + h / 3);
    int stride;
    uint32_t* p = (uint32_t*)pb->getBufferRW(video, &stride);
    for (int y = 0; y < video.height(); y++)
      for (int x = 0; x < video.width(); x++)
        p[y * stride + x] = (((x + tick * 3) & 255) << 16) | (((y * 2 + tick) & 255) << 8) | 150;
    pb->commitBufferRW(video);
    server->add_changed(core::Region(video));
    fflush(stdout);
  }

private:
  void fill(const core::Rect& r, uint32_t colour)
  {
    if (!r.is_empty()) pb->fillRect(r, &colour);
  }

  void allocate(int w, int h)
  {
    pb = new rfb::ManagedPixelBuffer(bgrx, w, h);
    int stride;
    uint32_t* p = (uint32_t*)pb->getBufferRW(pb->getRect(), &stride);
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++)
        p[y * stride + x] = ((40 + 60 * y / h) << 16) | ((70 + 50 * x / w) << 8) | (100 + 50 * y / h);
    pb->commitBufferRW(pb->getRect());
    fill({0, 0, w, 32}, 0xe8e8ea);
    for (int i = 0; i < 5; i++)
      fill({10 + i * 34, 6, 30 + i * 34, 26}, i ? 0x4a5568 : 0xc51a4a);
    fill({60, 90, w / 2 - 40, h - 110}, 0x1d1f21);
    fill({60, 90, w / 2 - 40, 114}, 0xd5d8dd);
    for (int i = 0; i < 14 && 130 + i * 22 < h - 130; i++)
      fill({76, 130 + i * 22, 76 + 60 + (i * 97) % (w / 3), 140 + i * 22}, i % 3 ? 0xa8b0b8 : 0x7ec97e);
    // Corner marks so the tests can check position and colour
    fill({0, h - 8, 8, h}, 0xff0000);
    fill({w - 8, h - 8, w, h}, 0x0000ff);
  }

  rfb::VNCServer* server = nullptr;
  rfb::ManagedPixelBuffer* pb = nullptr;
  core::Timer timer;
  int period;
  unsigned tick = 0;
  uint16_t buttons = 0;
  std::string reply;
};

int main(int argc, char** argv)
{
  if (argc < 4) {
    puts("dvnc_testserver PORT SECURITY_TYPES KEY_DIR [fps]");
    return 2;
  }
  const std::string keys = argv[3];
  setvbuf(stdout, nullptr, _IONBF, 0);
  network::initSockets();
  core::initStdIOLoggers();
  core::LogWriter::setLogParams("*:stderr:30");
  core::Configuration::setParam("SecurityTypes", argv[2]);
  core::Configuration::setParam("RSAKey", (keys + "/rsa.pem").c_str());
  core::Configuration::setParam("X509Cert", (keys + "/cert.pem").c_str());
  core::Configuration::setParam("X509Key", (keys + "/key.pem").c_str());
  core::Configuration::setParam("PlainUsers", "*");
  core::Configuration::setParam("RequireUsername", "1");
  const std::vector<uint8_t> secret = rfb::obfuscate("raspberr");
  const std::string passwordFile = keys + "/vncpasswd";
  if (FILE* f = fopen(passwordFile.c_str(), "wb")) {
    fwrite(secret.data(), 1, secret.size(), f);
    fclose(f);
  }
  core::Configuration::setParam("PasswordFile", passwordFile.c_str());

  try {
    Desktop desktop(argc > 4 ? atoi(argv[4]) : 30);
    rfb::VNCServerST server("raspberrypi", &desktop);
    std::list<network::SocketListener*> listeners;
    network::createLocalTcpListeners(&listeners, atoi(argv[1]));
    puts("listening");
    fflush(stdout);
    while (true) {
      const int ms = core::Timer::checkTimeouts();
      timeval tv = {ms / 1000, (ms % 1000) * 1000};
      fd_set reads, writes;
      FD_ZERO(&reads);
      FD_ZERO(&writes);
      for (network::SocketListener* l : listeners) FD_SET((SOCKET)l->getFd(), &reads);
      std::list<network::Socket*> socks;
      server.getSockets(&socks);
      for (network::Socket* s : socks) {
        if (s->isShutdownRead()) {
          server.removeSocket(s);
          delete s;
          puts("client left");
          continue;
        }
        FD_SET((SOCKET)s->getFd(), &reads);
        if (s->outStream().hasBufferedData()) FD_SET((SOCKET)s->getFd(), &writes);
      }
      if (select(0, &reads, &writes, nullptr, ms < 0 ? nullptr : &tv) < 0)
        break;
      for (network::SocketListener* l : listeners)
        if (FD_ISSET(l->getFd(), &reads))
          if (network::Socket* s = l->accept()) server.addSocket(s);
      server.getSockets(&socks);
      for (network::Socket* s : socks) {
        if (FD_ISSET(s->getFd(), &reads)) server.processSocketReadEvent(s);
        if (FD_ISSET(s->getFd(), &writes)) server.processSocketWriteEvent(s);
      }
    }
  } catch (std::exception& e) {
    printf("failed: %s\n", e.what());
    return 1;
  }
  return 0;
}
