// Stand-in for FLTK's window type, used by win32.cxx (keyboard grab).
#ifndef DVNC_FL_X_SHIM_H
#define DVNC_FL_X_SHIM_H
#include <windows.h>
class Fl_Window {
public:
  explicit Fl_Window(HWND h) : hwnd(h) {}
  bool fullscreen_active() const { return false; }
  HWND hwnd;
};
inline HWND fl_xid(const Fl_Window* win) { return win->hwnd; }
#endif
