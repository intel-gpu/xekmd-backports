/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BACKPORT_INTEL_VSEC_H
#define _BACKPORT_INTEL_VSEC_H

/*
 * BUILD_CONFIG=disablevsec, or XE_SKIP_VSEC=yes in /etc/dkms/intel-xe-dkms-build.conf:
 * Xe uses the base kernel's PMT/VSEC, which must match
 * the Xe PMT/VSEC interface (base kernel's responsibility).
 */
#if !IS_ENABLED(CPTCFG_INTEL_VSEC)
#include_next <linux/intel_vsec.h>
#else
#include <vsec/linux/intel_vsec.h>
#endif
#include <linux/module.h>

#ifdef BPM_MODULE_IMPORT_TO_STRING_LITERAL_PRESENT
MODULE_IMPORT_NS(INTEL_VSEC);
#else
MODULE_IMPORT_NS("INTEL_VSEC");
#endif

#endif /* _BACKPORT_INTEL_VSEC_H */
