/* logmask.h - keeps passwords out of logged protocol lines
 * Copyright 2000-2004 srvx Development Team
 *
 * This file is part of x3.
 *
 * x3 is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with srvx; if not, write to the Free Software Foundation,
 * Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA.
 */

#ifndef LOGMASK_H
#define LOGMASK_H

#include <stddef.h>

/* What a masked parameter reads. */
#define LOGMASK_TEXT "****"

/* Copies one protocol line to out with whatever may be a password
 * replaced by LOGMASK_TEXT, parameter by parameter, so that the line still
 * has as many of them.  outgoing says that x3 sent the line.  out is always
 * terminated; a result that does not fit is cut short.
 */
void logmask_line(const char *line, int outgoing, char *out, size_t outlen);

#endif /* LOGMASK_H */
