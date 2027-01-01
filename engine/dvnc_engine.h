/* D-VNC engine: a small C interface over TigerVNC's connection core.
 *
 * This is free software; you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your
 * option) any later version. See LICENCE.TXT.
 *
 * Every session owns one thread. Callbacks run on that thread, and every
 * dvnc_* call is safe from any other thread unless noted.
 */
#ifndef DVNC_ENGINE_H
#define DVNC_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef DVNC_BUILD
#define DVNC_API __declspec(dllexport)
#else
#define DVNC_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dvnc_session dvnc_session;

enum dvnc_close_reason {
  DVNC_CLOSED_LOCAL = 0,     /* dvnc_close() was called */
  DVNC_CLOSED_REMOTE = 1,    /* the connection dropped */
  DVNC_CLOSED_AUTH = 2,      /* the server refused the sign-in */
  DVNC_CLOSED_CANCELLED = 3, /* credentials or identity were declined */
  DVNC_CLOSED_ERROR = 4      /* protocol, encryption or other failure */
};

enum dvnc_identity_kind { DVNC_ID_CERTIFICATE = 1, DVNC_ID_HOST_KEY = 2 };

typedef struct { int32_t x, y, w, h; } dvnc_rect;

typedef struct {
  void* user;
  /* Session is up. `secure` is 1 when the transport is encrypted. */
  void (*connected)(void* user, const char* name, const char* security, int secure);
  void (*closed)(void* user, int reason, const char* message);
  /* Blocks for an answer. Return 0 to cancel. Buffers take UTF-8 with NUL. */
  int (*credentials)(void* user, int need_user, int secure,
                     char* username, size_t username_size,
                     char* password, size_t password_size);
  /* Blocks for an answer. `sha256` is lowercase hex. Return 0 to refuse. */
  int (*identity)(void* user, int kind, const char* sha256, const char* details);
  void (*resized)(void* user, int width, int height);
  /* Pixels are R,G,B,X bytes; only valid during the call. Stride in bytes. */
  void (*frame)(void* user, const uint8_t* pixels, int stride, int width, int height,
                const dvnc_rect* rects, int count);
  /* Straight-alpha RGBA. */
  void (*cursor)(void* user, int width, int height, int hot_x, int hot_y, const uint8_t* rgba);
  void (*clipboard)(void* user, const char* utf8);
  void (*name)(void* user, const char* name);
  void (*bell)(void* user);
  void (*leds)(void* user, unsigned state);
} dvnc_callbacks;

typedef struct {
  uint64_t bytes_in;
  uint64_t updates;
  uint64_t pixels;
  uint64_t line_bps;
  int32_t width, height;
  int32_t can_resize;
  char encoding[32];
} dvnc_stats;

/* quality: 0-9 JPEG quality, -1 lossless, -2 adapts to line speed.
 * colour: 0 full, 1 256 colours, 2 64 colours. compress: 0-9 or -1. */
typedef struct { int32_t quality, compress, colour; } dvnc_picture;

/* Takes ownership of a connected socket. `security_types` is a comma
 * separated list of TigerVNC security type names, or NULL for all. */
DVNC_API dvnc_session* dvnc_open(uintptr_t socket, const char* server_name,
                                 const char* security_types, int audio,
                                 dvnc_picture picture, dvnc_callbacks callbacks);
/* Ends the session and waits for its thread. Do not call from a callback. */
DVNC_API void dvnc_close(dvnc_session* s);

DVNC_API void dvnc_pointer(dvnc_session* s, int x, int y, unsigned buttons);
DVNC_API void dvnc_key(dvnc_session* s, int system_code, uint32_t key_code,
                       uint32_t keysym, int down);
DVNC_API void dvnc_release_keys(dvnc_session* s);
DVNC_API void dvnc_offer_clipboard(dvnc_session* s, const char* utf8);
DVNC_API void dvnc_set_picture(dvnc_session* s, dvnc_picture picture);
DVNC_API void dvnc_resize_remote(dvnc_session* s, int width, int height);
DVNC_API void dvnc_refresh(dvnc_session* s);
DVNC_API void dvnc_get_stats(dvnc_session* s, dvnc_stats* out);
DVNC_API uint32_t dvnc_keysym_from_unicode(uint32_t codepoint);

/* Keyboard. All of these belong to the thread that owns `hwnd`. */
typedef void (*dvnc_key_sink)(void* user, int system_code, uint32_t key_code,
                              uint32_t keysym, int down);
DVNC_API void dvnc_keyboard_start(dvnc_key_sink sink, void* user);
/* Feeds one WM_(SYS)KEY* message. Returns 1 if it was used. */
DVNC_API int dvnc_keyboard_message(void* hwnd, unsigned message, uintptr_t wparam,
                                   intptr_t lparam, uint32_t time);
DVNC_API void dvnc_keyboard_reset(void);
DVNC_API void dvnc_keyboard_set_leds(unsigned state);
/* Sends Win, Alt+Tab and friends to the window instead of Windows. */
DVNC_API int dvnc_keyboard_grab(void* hwnd, int on);

#ifdef __cplusplus
}
#endif
#endif
