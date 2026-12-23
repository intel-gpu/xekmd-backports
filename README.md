# Introduction

This branch provides essential kernel patches required to run Intel® Xe Graphics Driver and its child drivers on Linux kernel v6.6. These patches are necessary alongside the [DKMS release](https://github.com/intel-gpu/xekmd-backports/tree/releases/main) modules to enable full driver functionality. The patches backport critical kernel subsystem features from upstream stable kernels. Without these patches, Xe driver features will have limitations or will not work at all.


# Patches and Features
Below are list of patches to enable the features , based on feature requirement apply them to your existing kernel build to enable Xe features.

| Feature | Subsystem | Commit | Kernel Version | Patch File |
|---------|-----------|--------|----------------|------------|
| PCIe – RAS AER Error handling | PCI | [PCI/AER: Allow drivers to opt in to Bus Reset on Non-Fatal errors](https://patch.msgid.link/28fd805043bb57af390168d05abb30898cf4fc58.1755008151.git.lukas@wunner.de) | v6.18 | [0001-PCI-AER-Allow-drivers-to-opt-in-to-Bus-Reset-on-Non-.patch](backport/patches/base/0001-PCI-AER-Allow-drivers-to-opt-in-to-Bus-Reset-on-Non-.patch) |
| PCIe – RAS AER Error handling | PCI | [PCI/ERR: Ensure error recoverability at all times](https://patch.msgid.link/9e34ce61c5404e99ffdd29205122c6fb334b38aa.1763483367.git.lukas@wunner.de) | v6.19 | [0001-PCI-ERR-Ensure-error-recoverability-at-all-times.patch](backport/patches/base/0001-PCI-ERR-Ensure-error-recoverability-at-all-times.patch) |
| PCIe – RAS AER Error handling | PCI | [PCI: Update saved_config_space upon resource assignment](https://lore.kernel.org/all/febc3f354e0c1f5a9f5b3ee9ffddaa44caccf651.1776268054.git.lukas@wunner.de/) | v7.1 | [0001-PCI-Update-saved_config_space-upon-resource-assignme.patch](backport/patches/base/0001-PCI-Update-saved_config_space-upon-resource-assignme.patch) |
| SVM | MM | [mm/migrate: Add migrate_device_pfns](https://patchwork.freedesktop.org/patch/msgid/20250306012657.3505757-3-matthew.brost@intel.com) | v6.15 | [0001-mm-migrate-Add-migrate_device_pfns.patch](backport/patches/base/0001-mm-migrate-Add-migrate_device_pfns.patch) |
| SVM | MM | [mm/migrate: Trylock device page in do_swap_page](https://patchwork.freedesktop.org/patch/msgid/20250306012657.3505757-4-matthew.brost@intel.com) | v6.15 | [0001-mm-migrate-Trylock-device-page-in-do_swap_page.patch](backport/patches/base/0001-mm-migrate-Trylock-device-page-in-do_swap_page.patch) |
| THP | MM | [mm: allow compound zone device pages](https://lkml.kernel.org/r/67055d772e6102accf85161d0b57b0b3944292bf.1740713401.git-series.apopple@nvidia.com) | v6.15 | [0001-mm-allow-compound-zone-device-pages.patch](backport/patches/features/0001-mm-allow-compound-zone-device-pages.patch) |
| THP | MM | [mm/rmap: handle device-exclusive entries correctly in try_to_migrate_one()](https://lkml.kernel.org/r/20250210193801.781278-12-david@redhat.com) | v6.15 | [0001-mm-rmap-handle-device-exclusive-entries-correctly-in.patch](backport/patches/features/0001-mm-rmap-handle-device-exclusive-entries-correctly-in.patch) |
| THP | MM | [mm/zone_device: support large zone device private folios](https://lkml.kernel.org/r/20251001065707.920170-2-balbirs@nvidia.com) | v6.19 | [0001-mm-zone_device-support-large-zone-device-private-fol.patch](backport/patches/features/0001-mm-zone_device-support-large-zone-device-private-fol.patch) |
| THP | MM | [mm/zone_device: rename page_free callback to folio_free](https://lkml.kernel.org/r/20251001065707.920170-3-balbirs@nvidia.com) | v6.19 | [0001-mm-zone_device-rename-page_free-callback-to-folio_fr.patch](backport/patches/features/0001-mm-zone_device-rename-page_free-callback-to-folio_fr.patch) |
| THP | MM | [mm/huge_memory: add device-private THP support to PMD operations](https://lkml.kernel.org/r/20251001065707.920170-4-balbirs@nvidia.com) | v6.19 | [0001-mm-huge_memory-add-device-private-THP-support-to-PMD.patch](backport/patches/features/0001-mm-huge_memory-add-device-private-THP-support-to-PMD.patch) |
| THP | MM | [mm/rmap: extend rmap and migration support device-private entries](https://lkml.kernel.org/r/20251001065707.920170-5-balbirs@nvidia.com) | v6.19 | [0001-mm-rmap-extend-rmap-and-migration-support-device-pri.patch](backport/patches/features/0001-mm-rmap-extend-rmap-and-migration-support-device-pri.patch) |
| THP | MM | [mm/huge_memory: implement device-private THP splitting](https://lkml.kernel.org/r/20251001065707.920170-6-balbirs@nvidia.com) | v6.19 | [0001-mm-huge_memory-implement-device-private-THP-splittin.patch](backport/patches/features/0001-mm-huge_memory-implement-device-private-THP-splittin.patch) |
| THP | MM | [mm/migrate_device: handle partially mapped folios during collection](https://lkml.kernel.org/r/20251001065707.920170-7-balbirs@nvidia.com) | v6.19 | [0001-mm-migrate_device-handle-partially-mapped-folios-dur.patch](backport/patches/features/0001-mm-migrate_device-handle-partially-mapped-folios-dur.patch) |
| THP | MM | [mm/migrate_device: implement THP migration of zone device pages](https://lkml.kernel.org/r/20251001065707.920170-8-balbirs@nvidia.com) | v6.19 | [0001-mm-migrate_device-implement-THP-migration-of-zone-de.patch](backport/patches/features/0001-mm-migrate_device-implement-THP-migration-of-zone-de.patch) |
| THP | MM | [mm/memory/fault: add THP fault handling for zone device private pages](https://lkml.kernel.org/r/20251001065707.920170-9-balbirs@nvidia.com) | v6.19 | [0001-mm-memory-fault-add-THP-fault-handling-for-zone-devi.patch](backport/patches/features/0001-mm-memory-fault-add-THP-fault-handling-for-zone-devi.patch) |
| THP | MM | [mm/memremap: add driver callback support for folio splitting](https://lkml.kernel.org/r/20251001065707.920170-11-balbirs@nvidia.com) | v6.19 | [0001-mm-memremap-add-driver-callback-support-for-folio-sp.patch](backport/patches/features/0001-mm-memremap-add-driver-callback-support-for-folio-sp.patch) |
| THP | MM | [mm/migrate_device: add THP splitting during migration](https://lkml.kernel.org/r/20251001065707.920170-12-balbirs@nvidia.com) | v6.19 | [0001-mm-migrate_device-add-THP-splitting-during-migration.patch](backport/patches/features/0001-mm-migrate_device-add-THP-splitting-during-migration.patch) |
| THP | MM | [mm/hmm: populate PFNs from PMD swap entry](https://lkml.kernel.org/r/20250908091052.612303-1-francois.dugast@intel.com) | v6.18 | [0001-mm-hmm-populate-PFNs-from-PMD-swap-entry.patch](backport/patches/features/0001-mm-hmm-populate-PFNs-from-PMD-swap-entry.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Use accessors to DW_IC_INTR_MASK register](https://patchwork.ozlabs.org/project/linux-i2c/patch/20240131141653.2689260-4-jarkko.nikula@linux.intel.com/) | v6.9 | [0001-i2c-designware-Use-accessors-to-DW_IC_INTR_MASK-regi.patch](backport/patches/base/0001-i2c-designware-Use-accessors-to-DW_IC_INTR_MASK-regi.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Implement generic polling mode code](https://patchwork.ozlabs.org/project/linux-i2c/patch/20240131141653.2689260-8-jarkko.nikula@linux.intel.com/) | v6.9 | [0001-i2c-designware-Implement-generic-polling-mode-code.patch](backport/patches/base/0001-i2c-designware-Implement-generic-polling-mode-code.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Use polling by default when there is no IRQ resource](https://lore.kernel.org/r/20250701122252.2590230-2-heikki.krogerus@linux.intel.com) | v6.17 | [0001-i2c-designware-Use-polling-by-default-when-there-is-.patch](backport/patches/base/0001-i2c-designware-Use-polling-by-default-when-there-is-.patch) |
| I2C – SMBUS/AMC | i2c-designware | [i2c: designware: Don't warn about missing get_clk_rate_khz](https://lore.kernel.org/r/20250513124015.2568924-1-heikki.krogerus@linux.intel.com) | v6.16 | [0001-i2c-designware-Don-t-warn-about-missing-get_clk_rate.patch](backport/patches/base/0001-i2c-designware-Don-t-warn-about-missing-get_clk_rate.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Detect device replacement during system sleep](https://lore.kernel.org/r/a1afaa12f341d146ecbea27c1743661c71683833.1716992815.git.lukas@wunner.de) | v6.11 | [0001-PCI-pciehp-Detect-device-replacement-during-system-s.patch](backport/patches/base/0001-PCI-pciehp-Detect-device-replacement-during-system-s.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Avoid unnecessary device replacement check](https://lore.kernel.org/r/02f166e24c87d6cde4085865cce9adfdfd969688.1741674172.git.lukas@wunner.de) | v6.15 | [0001-PCI-pciehp-Avoid-unnecessary-device-replacement-chec.patch](backport/patches/base/0001-PCI-pciehp-Avoid-unnecessary-device-replacement-chec.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore Presence Detect Changed caused by DPC](https://patch.msgid.link/fa264ff71952915c4e35a53c89eb0cde8455a5c5.1744298239.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-Presence-Detect-Changed-caused-by-.patch](backport/patches/base/0001-PCI-pciehp-Ignore-Presence-Detect-Changed-caused-by-.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore Link Down/Up caused by Secondary Bus Reset](https://patch.msgid.link/d04deaf49d634a2edf42bf3c06ed81b4ca54d17b.1744298239.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-Link-Down-Up-caused-by-Secondary-B.patch](backport/patches/base/0001-PCI-pciehp-Ignore-Link-Down-Up-caused-by-Secondary-B.patch) |
| PCIe – Hotplug DPC/SBR handling | PCI | [PCI: pciehp: Ignore belated Presence Detect Changed caused by DPC](https://patch.msgid.link/d9c4286a16253af7e93eaf12e076e3ef3546367a.1750257164.git.lukas@wunner.de) | v6.16 | [0001-PCI-pciehp-Ignore-belated-Presence-Detect-Changed-ca.patch](backport/patches/base/0001-PCI-pciehp-Ignore-belated-Presence-Detect-Changed-ca.patch) |
| PCIe – Hotplug safe bridge reset | PCI | [PCI: Make reset_subordinate hotplug safe](https://patch.msgid.link/20260217160836.2709885-4-kbusch@meta.com) | v7.1 | [0001-PCI-Make-reset_subordinate-hotplug-safe.patch](backport/patches/base/0001-PCI-Make-reset_subordinate-hotplug-safe.patch) |
| PCIe – Hotplug safe bridge reset | PCI | [PCI: Don't fallback to bus reset after failed slot reset](https://patch.msgid.link/20260421150644.3543733-1-kbusch@meta.com) | v7.1 | [0001-PCI-Don-t-fallback-to-bus-reset-after-failed-slot-re.patch](backport/patches/base/0001-PCI-Don-t-fallback-to-bus-reset-after-failed-slot-re.patch) |

# Patch Integration

Apply patches to your Linux kernel v6.6 LTS tree based on the features you require from the table above. Patches are available under the `backport/patches/base/` and `backport/patches/features/` directories and listed in the `series` file.

To apply specific patches:

```bash
cd <your-kernel-tree>
git am /path/to/xekmd-backports/backport/patches/<base|features>/<patch-name>.patch
```

To apply all patches:

Follow the order from [series](series) file:

```bash
cd <your-kernel-tree>
git am /path/to/xekmd-backports/backport/patches/<base|features>/<patch-name>.patch
```

**Note:** This branch is regularly updated to track the latest Linux kernel v6.6 LTS releases, ensuring compatibility and stability.

# Testing and Validation

For testing purposes, use the `backport.sh` script to automatically download Linux kernel v6.6 and apply all patches from the series file. The script creates a patched kernel tree in the `kernel/` directory with each patch applied as a git commit.

```bash
./backport.sh -c
```

Build and install the patched kernel on your target system, then install the [DKMS release](https://github.com/intel-gpu/xekmd-backports/tree/releases/main) modules to verify full Xe driver functionality.

# Contributing

This branch does not accept direct patch contributions. All kernel patches must first be available in the kernel-backport branch (e.g., `kernel-backport/main`) either as part of the base kernel or as patches in that branch. Once patches are available there and the out-of-tree (OOT) backport utilizes those patches, they can be integrated into this branch.

For DKMS module contributions, please refer to the [oot-backport](https://github.com/intel-gpu/xekmd-backports/tree/oot-backport/main) branch.

# License

This work is a subset of the Linux kernel as such we keep the kernel's
Copyright practice. Some files may have their own copyright and in those
cases the license is mentioned in the file.
