/* Copyright (C) 2002-2005 RealVNC Ltd.  All Rights Reserved.
 * 
 * This is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 * 
 * This software is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this software; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307,
 * USA.
 */
/* Changed for D-VNC in 2026 and 2027. See third_party/tigervnc/README.md. */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <core/Exception.h>
#include <core/i18n.h>

#include <rdr/RandomStream.h>

#include <stdexcept>

#ifdef WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <errno.h>
#endif

using namespace rdr;

// These bytes become encryption keys, so there is deliberately no weaker
// fallback: without a system random source the connection has to fail.

RandomStream::RandomStream()
{
#ifndef WIN32
  fp = fopen("/dev/urandom", "r");
  if (!fp)
    fp = fopen("/dev/random", "r");
  if (!fp)
    throw core::posix_error(_("No system random source available"), errno);
#endif
}

RandomStream::~RandomStream() {
#ifndef WIN32
  fclose(fp);
#endif
}

bool RandomStream::fillBuffer() {
#ifdef WIN32
  if (BCryptGenRandom(nullptr, (PUCHAR)end, (ULONG)availSpace(),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
    throw std::runtime_error(_("Failed to generate random data"));
  end += availSpace();
#else
  size_t n = fread((uint8_t*)end, 1, availSpace(), fp);
  if (n <= 0)
    throw core::posix_error(_("Failed to generate random data"), errno);
  end += n;
#endif

  return true;
}
