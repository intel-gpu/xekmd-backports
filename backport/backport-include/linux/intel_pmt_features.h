/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _BACKPORT_INTEL_PMT_FEATURES_H
#define _BACKPORT_INTEL_PMT_FEATURES_H

#if !IS_ENABLED(CPTCFG_INTEL_VSEC) && defined(BPM_INTEL_VSEC_XE_API_PRESENT)
#include_next <linux/intel_pmt_features.h>
#else
#include <vsec/linux/intel_pmt_features.h>
#endif

#endif /* _BACKPORT_INTEL_PMT_FEATURES_H */
