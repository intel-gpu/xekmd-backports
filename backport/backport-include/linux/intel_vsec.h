/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BACKPORT_INTEL_VSEC_H
#define _BACKPORT_INTEL_VSEC_H

/*
 * BUILD_CONFIG=disablevsec: Xe uses the base kernel's PMT/VSEC if configure found
 * the Xe PMT/VSEC API there (base kernel's responsibility); otherwise the backport
 * header stubs out registration and Xe is built without PMT/VSEC support.
 */
#if !IS_ENABLED(CPTCFG_INTEL_VSEC) && defined(BPM_INTEL_VSEC_XE_API_PRESENT)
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
