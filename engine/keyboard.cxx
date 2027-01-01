#include <config.h>

#include <windows.h>

#include <map>
#include <memory>

#include <FL/Fl.H>
#include <FL/x.H>

#include "KeyboardWin32.h"
#include "keysym2ucs.h"
#include "win32.h"
#include "dvnc_engine.h"

// ---- FLTK timer stand-in: one-shot timers on the UI thread ----

struct Shot { Fl_Timeout_Handler cb; void* data; };
static std::map<UINT_PTR, Shot> shots;

static VOID CALLBACK fire(HWND, UINT, UINT_PTR id, DWORD)
{
  KillTimer(nullptr, id);
  auto it = shots.find(id);
  if (it == shots.end())
    return;
  Shot shot = it->second;
  shots.erase(it);
  shot.cb(shot.data);
}

void Fl::add_timeout(double seconds, Fl_Timeout_Handler cb, void* data)
{
  UINT_PTR id = SetTimer(nullptr, 0, (UINT)(seconds * 1000), fire);
  if (id)
    shots[id] = {cb, data};
}

void Fl::remove_timeout(Fl_Timeout_Handler cb, void* data)
{
  for (auto it = shots.begin(); it != shots.end();) {
    if (it->second.cb == cb && (!data || it->second.data == data)) {
      KillTimer(nullptr, it->first);
      it = shots.erase(it);
    } else {
      ++it;
    }
  }
}

// ---- Keyboard translation ----

class Sink : public KeyboardHandler
{
public:
  void handleKeyPress(int system, uint32_t code, uint32_t sym) override
  {
    if (out) out(user, system, code, sym, 1);
  }
  void handleKeyRelease(int system) override
  {
    if (out) out(user, system, 0, 0, 0);
  }
  dvnc_key_sink out = nullptr;
  void* user = nullptr;
};

static Sink sink;
static std::unique_ptr<KeyboardWin32> keyboard;
static std::unique_ptr<Fl_Window> grabbed;

extern "C" {

void dvnc_keyboard_start(dvnc_key_sink out, void* user)
{
  sink.out = out;
  sink.user = user;
  if (!keyboard)
    keyboard.reset(new KeyboardWin32(&sink));
}

int dvnc_keyboard_message(void* hwnd, unsigned message, uintptr_t wparam,
                          intptr_t lparam, uint32_t time)
{
  if (!keyboard)
    return 0;
  MSG msg = {};
  msg.hwnd = (HWND)hwnd;
  msg.message = message;
  msg.wParam = wparam;
  msg.lParam = lparam;
  msg.time = time;
  if (keyboard->isKeyboardReset(&msg)) {
    keyboard->reset();
    return 0;
  }
  return keyboard->handleEvent(&msg) ? 1 : 0;
}

void dvnc_keyboard_reset(void)
{
  if (keyboard)
    keyboard->reset();
}

void dvnc_keyboard_set_leds(unsigned state)
{
  if (keyboard)
    keyboard->setLEDState(state);
}

int dvnc_keyboard_grab(void* hwnd, int on)
{
  if (grabbed) {
    win32_disable_lowlevel_keyboard(grabbed.get());
    grabbed.reset();
  }
  if (!on)
    return 1;
  grabbed.reset(new Fl_Window((HWND)hwnd));
  if (win32_enable_lowlevel_keyboard(grabbed.get()) != 0) {
    grabbed.reset();
    return 0;
  }
  return 1;
}

uint32_t dvnc_keysym_from_unicode(uint32_t codepoint)
{
  return ucs2keysym(codepoint);
}

}
