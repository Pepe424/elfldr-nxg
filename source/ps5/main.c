/* Copyright (C) 2024 John Törnblom
   Copyright (C) 2026 ItsJokerZz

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

#include <ps5/kernel.h>
#include <signal.h>
#include <sys/thr.h>
#include <unistd.h>

#include "asset.h"
#include "elfldr.h"
#include "log.h"
#include "notify.h"
#include <ptrace.h>

INCASSET(bootstrap_elf, "build/ps5/objects/bootstrap.elf");

static char *const bootstrap_argv[] = { "elfldr-bootstrap", 0 };

/* ptrace syscalls only work in debug mode. Switch it on by setting the target
 * id to 0x82 and the utoken, security and qa flag bits it checks, writing
 * only the values that differ. */
static int
enable_debug_mode(void) {
  uint8_t qa_flags[16];
  uint32_t sec_flags;
  uint8_t utok_flags;
  uint8_t target_id;

  if(kernel_get_targetid(&target_id)) {
    return -1;
  }
  if(kernel_get_secflags(&sec_flags)) {
    return -1;
  }
  if(kernel_get_utokflags(&utok_flags)) {
    return -1;
  }
  if(kernel_get_qaflags(qa_flags)) {
    return -1;
  }

  if(target_id != 0x82) {
    if(kernel_set_targetid(0x82)) {
      return -1;
    }
  }
  if((utok_flags & 0x01) != 0x01) {
    if(kernel_set_utokflags(utok_flags | 0x01)) {
      return -1;
    }
  }
  if((sec_flags & 0x14) != 0x14) {
    if(kernel_set_secflags(sec_flags | 0x14)) {
      return -1;
    }
  }
  if((qa_flags[1] & 0x03) != 0x03 || (qa_flags[2] & 0x01) != 0x01) {
    qa_flags[1] |= 0x03;
    qa_flags[2] |= 0x01;
    if(kernel_set_qaflags(qa_flags)) {
      return -1;
    }
  }

  return 0;
}

/* Install or replace the elfldr bootstrap. If elfldr.elf already runs, spawn
 * the bootstrap over it; otherwise attach to SceRedisServer with ptrace and
 * run bootstrap.elf inside it. Our credentials are raised for the attach and
 * restored afterwards. */
int
main() {
  pid_t mypid = getpid();
  uid_t uid = getuid();
  uint8_t caps[16];
  uint64_t authid;
  intptr_t jaildir;
  intptr_t vnode;
  pid_t vpid;
  int ret;

  thr_set_name(-1, "elfldr.elf");
  notify("Bootstrapping elfldr.elf...");
  LOG_PUTS("Bootstrapping elfldr.elf...");

  if(elfldr_sanity_check(bootstrap_elf, bootstrap_elf_size)) {
    LOG_PUTS("bootstrap.elf is corrupted");
    return -1;
  }

  if(enable_debug_mode()) {
    LOG_PUTS("enable_debug_mode failed");
    return -1;
  }

  if(elfldr_find_pid("elfldr.elf") > 0) {
    LOG_PUTS("elfldr.elf is already running, replacing it");
    notify("Replacing elfldr.elf...");

    signal(SIGCHLD, SIG_IGN);
    if(elfldr_spawn(-1, bootstrap_argv, bootstrap_elf, bootstrap_elf_size)
       < 0) {
      LOG_PUTS("Unable to spawn bootstrap.elf");
      return -1;
    }

    return 0;
  }

  if(!(vnode = kernel_get_proc_rootdir(mypid))) {
    LOG_PUTS("kernel_get_proc_rootdir failed");
    return -1;
  }
  jaildir = kernel_get_proc_jaildir(mypid);
  if(kernel_get_ucred_caps(mypid, caps)) {
    LOG_PUTS("kernel_get_ucred_caps failed");
    return -1;
  }
  if(!(authid = kernel_get_ucred_authid(mypid))) {
    LOG_PUTS("kernel_get_ucred_authid failed");
    return -1;
  }

  if((vpid = elfldr_find_pid("SceRedisServer")) < 0) {
    LOG_PUTS("elfldr_find_pid failed");
    return -1;
  } else if(elfldr_raise_privileges(mypid)) {
    LOG_PUTS("Unable to raise privileges");
    ret = -1;
  } else if(pt_attach(vpid)) {
    LOG_PERROR("pt_attach");
    ret = -1;
  } else {
    ret = elfldr_exec(vpid, -1, bootstrap_elf);
  }

  if(kernel_set_proc_jaildir(mypid, jaildir)) {
    LOG_PUTS("kernel_set_proc_jaildir failed");
    ret = -1;
  }
  if(kernel_set_proc_rootdir(mypid, vnode)) {
    LOG_PUTS("kernel_set_proc_rootdir failed");
    ret = -1;
  }
  if(kernel_set_ucred_caps(mypid, caps)) {
    LOG_PUTS("kernel_set_ucred_caps failed");
    ret = -1;
  }
  if(kernel_set_ucred_uid(mypid, uid)) {
    LOG_PUTS("kernel_set_ucred_uid failed");
    ret = -1;
  }
  if(kernel_set_ucred_authid(mypid, authid)) {
    LOG_PUTS("kernel_set_ucred_authid failed");
    ret = -1;
  }

  return ret;
}
