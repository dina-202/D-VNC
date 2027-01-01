// Stand-in for the two FLTK timer calls KeyboardWin32.cxx needs, so the
// keyboard translator can be reused unchanged without linking FLTK.
#ifndef DVNC_FL_SHIM_H
#define DVNC_FL_SHIM_H
typedef void (*Fl_Timeout_Handler)(void* data);
class Fl {
public:
  static void add_timeout(double seconds, Fl_Timeout_Handler cb, void* data);
  static void remove_timeout(Fl_Timeout_Handler cb, void* data = nullptr);
};
#endif
