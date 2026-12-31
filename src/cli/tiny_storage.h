/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot (Tiny Container fork).
 */

#ifndef TINY_STORAGE_H
#define TINY_STORAGE_H

#include <stdbool.h>

#include "tracee/tracee.h"

extern void tiny_storage_enable(Tracee *tracee);
extern bool tiny_storage_is_enabled(void);
extern void tiny_storage_start_listener(void);
extern void tiny_storage_process_pending(void);

#endif /* TINY_STORAGE_H */
