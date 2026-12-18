/* Copyright (C) 2026 m0zz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#pragma once

#include <unistd.h>

#include "log.h"

#define SYS_SET_VM_CONTAINER 0x22f
#define SYS_DMEM_CONTAINER 0x24a

#define CONTAINER_QUERY -1
#define SYSTEM_CONTAINER 0

/* Moves the calling process out of an application's memory containers.
 *
 * A process carries a VM container id and a direct-memory container id: 1 for
 * a game, 0 for system processes. A forked child inherits both, and neither
 * exec nor sys_budget_set with a system budget resets them. A payload spawned
 * from inside a game therefore keeps running in the game's containers (the
 * kernel's exec log shows "vm#1, dmem#1"). When the game is closed the kernel
 * tears those containers down and the console goes down a few seconds later.
 *
 * Both syscalls return the current id when called with -1. Nothing is changed
 * unless the process really sits in an application container, so a spawn from
 * a system process is left alone. */
static inline void
elfldr_leave_app_containers(void) {
#if defined(__ORBIS__)
  const long vm = syscall(SYS_SET_VM_CONTAINER, CONTAINER_QUERY);
  const long dmem = syscall(SYS_DMEM_CONTAINER, CONTAINER_QUERY);

  if(vm <= SYSTEM_CONTAINER && dmem <= SYSTEM_CONTAINER) {
    return;
  }

  if(syscall(SYS_SET_VM_CONTAINER, SYSTEM_CONTAINER) < 0) {
    LOG_PERROR("sys_set_vm_container");
  }
  if(syscall(SYS_DMEM_CONTAINER, SYSTEM_CONTAINER) < 0) {
    LOG_PERROR("sys_dmem_container");
  }
#endif
}
