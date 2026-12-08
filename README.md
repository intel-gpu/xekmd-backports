
# Introduction

This repo is intended to provide a preview of Intel® Graphics Driver (xe) for the next generation of GPUs, which are yet to be fully available on the mainline kernel.

This repo contains patches that are already merged in [drm-tip](https://gitlab.freedesktop.org/drm/tip) or sent to drm mailing list for review.

Since it is just for showcasing the capabilities of the next-gen GPUs so quality is not guaranteed and any issue needs to be reproduced and reported on [drm-tip](https://drm.pages.freedesktop.org/intel-docs/how-to-file-i915-bugs.html).


# Contains
|   |   | |
|-- |---|-- |
|1. | Patches from drm-tip.| backport/patches/base | |
|2. | Feature patches send to public mailing list for review |backport/patches/features |
|3. | Script to create kernel | backport.sh|
|4. | File containing list of patches to pick-up and apply on top of kernel | series|
|5. | xFile patches (direct GPU-to-storage I/O), see [xFile](#xfile) | backport/patches/xFile |

Note: 
1. Patches present in base will be removed once merged in mainline kernel.
2. Patches present in features are dynamic in nature, they may change frequently and removed once merged in drm-tip.
3. Patches present in features will use prelim uapi to avoid conflict in updates, once patches are merged in drm-tip, uapi will change from prelim to normal.
4. prelim uapi will be maintained at [drm-uapi-helper](https://github.com/intel-gpu/drm-uapi-helper/tree/xe).
5. Patches present in oot directory are applied only when using the `-c <oot>` option.
6. Patches present in xFile directory are applied only when using the `-c xfile` option.

# Available Branches

| Branch Name | Kernel Version | Status |
|-------------|----------------|--------|
| kernel-backport/main | 7.3 | Active |
| kernel-backport/v7.1 | 7.1 | Active |
| kernel-backport/v7.0 | 7.0 | Frozen |
| kernel-backport/v6.17 | 6.17 | Frozen |
| kernel-backport/v6.14 | 6.14 | Frozen |
| kernel-backport/v6.11 | 6.11 | Frozen |

**Note:** Choose the appropriate branch based on your target kernel version. Frozen branches are no longer actively maintained.

# Usage
We download a stable Linux kernel and maintain all custom changes as patch files listed in series files.
These patches are organized in the base and features directories. When creating a kernel tree, the patches from the series files are applied on top of the downloaded kernel, resulting in a custom kernel tree with all required changes.
backport.sh < options >

||options |description |
|-- |--|--| 
|1. |create-tree| Create kernel tree based on given option <base/features/oot/xfile> (default)|
|2. |delete-tree| Delete the tree|
|3. |reset-tree| Delete the existing tree and re-create it|
|4. |override| Overrides existing tree|

## Examples

### Create tree with out-of-tree (OOT) patches included
```bash
./backport.sh -c oot
```
This applies all patches including those in `backport/patches/oot/` directory.

### Create tree with the xFile patches included
```bash
./backport.sh -c xfile
```
This applies the base, features and staging patches, then those in `backport/patches/xFile/`. See [xFile](#xfile).

# Debugging

## Building and Testing Custom Kernel

After creating the custom kernel tree using `./backport.sh`, you can build and test your changes:

### 1. Navigate to Kernel Tree and Make Changes
```bash
cd <generated-kernel-tree>
```

The kernel tree is maintained by git, allowing you to track and manage changes.

**Make your code changes** in the kernel tree (edit driver files, add features, fix bugs, etc.) before proceeding to build.
### 2. First Build - Create DEB Package
For the initial build, compile and install the complete DEB package:

### 3. Subsequent Builds - Build .ko Module Only
From the next iteration onwards, you can build only the kernel module (.ko) for faster testing

### 4. Add and Commit Changes
Track your changes using git:

```bash
git add <modified-files>
git commit -m "Your change description"
```
# Contributing

## Adding Patches

### 1. Create Your Patch
Generate patch files from your generated kernel folder:
```bash
git format-patch -N1 <commit-hash> --zero-commit
```

### 2. Choose Location
Place the patch in the appropriate directory based on patch type:

#### Directory Structure:
```
backport/patches/
├── base/           # All fixes and patches merged in drm-tip
├── features/       # Feature patches under review or part of upstream
│   ├── <feature 1>
│   ├── <feature 2>
│   ├── .
│   ├── .
│   └── <feature N>
├── fixes           # Fixes which are related to features
│   ├── <feature 1>
│   ├── <feature 2>
│   ├── .
│   ├── .
│   └── <feature N>
└── oot/            # Out-of-tree patches
```

#### Placement Rules:
- **`backport/patches/base/`** - For all fixes and patches already merged in drm-tip
- **`backport/patches/features/<feature-name>/`** - For new feature patches under review
  - Place feature patches in the appropriate feature subdirectory
  - If the feature directory doesn't exist, create one with a descriptive name
- **`backport/patches/fixes/<feature-name>/`** Fixes related to feature
**`backport/patches/oot/`** - For out-of-tree patches.

**Examples:**
- Bug fix → `backport/patches/base/0001-fix-memory-leak.patch`
- SR-IOV feature → `backport/patches/features/sriov/0001-add-sriov-support.patch`
- EU Debug feature → `backport/patches/features/eu-debug/0001-enable-eu-debug.patch`

### 3. Copy Patch File
```bash
# For base patches
cp <your-patch>.patch backport/patches/base/

# For feature patches
cp <your-patch>.patch backport/patches/features/<feature-name>

# For Feature Fixes patches
cp <your-patch>.patch backport/patches/fixes/<feature-name>
```

### 4. Update Series File
Add your created patch to the "series" file in the repo folder.

* For base patches - add to the end of base section "# base"
* For feature patches - add to the feature section denoted by "# < feature-name > "; For example: "# sriov"
* For feature fix patches - if fixes, add to the feature section under fixes denoted by "# < feature-name > "; For example: "# sriov"


**Important Notes:**
- **Patch numbering**: All patches must start with `0001-` prefix (not sequential numbering)
- **Patch order matters**: Place patches according to their dependencies in the series file
- **Fix Ordering**:  Fixes should be added in series as per the sequence of landing on upstream kernel.
- **Manual editing**: You can also manually edit the series file to insert patches at specific positions

**Example series file:**
```
0001-fix-initialization.patch
0001-add-new-feature.patch
0001-update-documentation.patch
```

### 5. Verify
Test that patches apply correctly. This will generate the kernel tree with your changes:
```bash
./backport.sh create-tree [base|features]
```

**Important:** Ensure there are **no conflicts** during tree generation. If conflicts occur, the patch cannot be merged and must be resolved before submission.

After successful tree generation, verify your changes:

### 6. Submit
- Commit your changes (patch file + series file update)
- Create a pull request with clear description
- Reference upstream commit or mailing list discussion

# xFile

xFile is not an Xe feature. It is direct GPU-to-storage I/O: io_uring reads
and writes to and from a dma-buf, such as Xe device memory, with no bounce
through system memory. The patches below backport the upstream dma-buf
read/write series (merged in Linux v7.4) and two mainline fixes to its NVMe
code, and add file system support (XFS and ext4 direct I/O, with the iomap,
block and io_uring changes it needs) that is not upstream yet, so that xFile
can be tested together with the Xe KMD backports on v7.3. They live in
`backport/patches/xFile/`, in the `# xFile` section of `series` (after
`# staging`, before `# oot`), and are applied only when requested:

```bash
./backport.sh -c xfile
```

`./backport.sh -c`, `-c features`, `-c base` and `-c oot` build the same trees
as before; they skip the `# xFile` section.

| Feature | Subsystem | Commit | Kernel Version | Patch File |
|---------|-----------|--------|----------------|------------|
| xFile – dma-buf I/O | dma-buf | [dma-buf: introduce initial file I/O infrastructure](https://git.kernel.org/torvalds/c/0d3120db2cbe) | v7.4 | [0001-dma-buf-introduce-initial-file-I-O-infrastructure.patch](backport/patches/xFile/0001-dma-buf-introduce-initial-file-I-O-infrastructure.patch) |
| xFile – dma-buf I/O | iov_iter | [iov_iter: add iterator type for dmabuf maps](https://git.kernel.org/torvalds/c/aeb3bb52052b) | v7.4 | [0001-iov_iter-add-iterator-type-for-dmabuf-maps.patch](backport/patches/xFile/0001-iov_iter-add-iterator-type-for-dmabuf-maps.patch) |
| xFile – dma-buf I/O | block | [block: always adjust bi_offset on bio_advance_iter](https://git.kernel.org/torvalds/c/801503b9a66f) | v7.4 | [0001-block-always-adjust-bi_offset-on-bio_advance_iter.patch](backport/patches/xFile/0001-block-always-adjust-bi_offset-on-bio_advance_iter.patch) |
| xFile – dma-buf I/O | block | [block: introduce dma map backed bio type](https://git.kernel.org/torvalds/c/d88e44f43e93) | v7.4 | [0001-block-introduce-dma-map-backed-bio-type.patch](backport/patches/xFile/0001-block-introduce-dma-map-backed-bio-type.patch) |
| xFile – dma-buf I/O | block | [block: add dma-buf support for raw bdev](https://git.kernel.org/torvalds/c/839231d19393) | v7.4 | [0001-block-add-dma-buf-support-for-raw-bdev.patch](backport/patches/xFile/0001-block-add-dma-buf-support-for-raw-bdev.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: rename nvme_pci_sgl_set_data to nvme_pci_dma_iter_set_sgl](https://git.kernel.org/torvalds/c/a03648e2efda) | v7.4 | [0001-nvme-pci-rename-nvme_pci_sgl_set_data-to-nvme_pci_dm.patch](backport/patches/xFile/0001-nvme-pci-rename-nvme_pci_sgl_set_data-to-nvme_pci_dm.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: implement dma-buf backed requests](https://git.kernel.org/torvalds/c/ce5e386c1108) | v7.4 | [0001-nvme-pci-implement-dma-buf-backed-requests.patch](backport/patches/xFile/0001-nvme-pci-implement-dma-buf-backed-requests.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: add SGL support for the dmabuf path](https://git.kernel.org/torvalds/c/d5c8cfd41d25) | v7.4 | [0001-nvme-pci-add-SGL-support-for-the-dmabuf-path.patch](backport/patches/xFile/0001-nvme-pci-add-SGL-support-for-the-dmabuf-path.patch) |
| xFile – dma-buf I/O | io_uring/rsrc | [io_uring/rsrc: introduce buf registration structure](https://git.kernel.org/torvalds/c/727a66ad21b0) | v7.4 | [0001-io_uring-rsrc-introduce-buf-registration-structure.patch](backport/patches/xFile/0001-io_uring-rsrc-introduce-buf-registration-structure.patch) |
| xFile – dma-buf I/O | io_uring/rsrc | [io_uring/rsrc: extend buffer update](https://git.kernel.org/torvalds/c/a5819c456b71) | v7.4 | [0001-io_uring-rsrc-extend-buffer-update.patch](backport/patches/xFile/0001-io_uring-rsrc-extend-buffer-update.patch) |
| xFile – dma-buf I/O | io_uring/rsrc | [io_uring/rsrc: add uncloneable regbuf flag](https://git.kernel.org/torvalds/c/13b1690bb476) | v7.4 | [0001-io_uring-rsrc-add-uncloneable-regbuf-flag.patch](backport/patches/xFile/0001-io_uring-rsrc-add-uncloneable-regbuf-flag.patch) |
| xFile – dma-buf I/O | io_uring/rsrc | [io_uring/rsrc: add regbuf import flags](https://git.kernel.org/torvalds/c/d218f3e38190) | v7.4 | [0001-io_uring-rsrc-add-regbuf-import-flags.patch](backport/patches/xFile/0001-io_uring-rsrc-add-regbuf-import-flags.patch) |
| xFile – dma-buf I/O | io_uring/rsrc | [io_uring/rsrc: add dmabuf backed registered buffers](https://git.kernel.org/torvalds/c/62e4bf5b25d4) | v7.4 | [0001-io_uring-rsrc-add-dmabuf-backed-registered-buffers.patch](backport/patches/xFile/0001-io_uring-rsrc-add-dmabuf-backed-registered-buffers.patch) |
| xFile – dma-buf I/O | block | [block: fix indention for dma-buf checks](https://git.kernel.org/torvalds/c/20d808694e40) | v7.4 | [0001-block-fix-indention-for-dma-buf-checks.patch](backport/patches/xFile/0001-block-fix-indention-for-dma-buf-checks.patch) |
| xFile – dma-buf I/O | dma-buf-io | [dma-buf-io: fix typos in kernel docs](https://git.kernel.org/torvalds/c/44e75dbecb19) | v7.4 | [0001-dma-buf-io-fix-typos-in-kernel-docs.patch](backport/patches/xFile/0001-dma-buf-io-fix-typos-in-kernel-docs.patch) |
| xFile – dma-buf I/O | dma-buf-io | [dma-buf-io: document dma_buf_io_init_map](https://git.kernel.org/torvalds/c/aeef964d73db) | v7.4 | [0001-dma-buf-io-document-dma_buf_io_init_map.patch](backport/patches/xFile/0001-dma-buf-io-document-dma_buf_io_init_map.patch) |
| xFile – dma-buf I/O | io_uring/dma-buf | [io_uring/dma-buf: allow cloning registered dma-bufs](https://git.kernel.org/torvalds/c/f57b957778a3) | v7.4 | [0001-io_uring-dma-buf-allow-cloning-registered-dma-bufs.patch](backport/patches/xFile/0001-io_uring-dma-buf-allow-cloning-registered-dma-bufs.patch) |
| xFile – dma-buf I/O | block | [block: reject dma-bufs larger than 4GiB](https://git.kernel.org/torvalds/c/bcbd808652e1) | v7.4 | [0001-block-reject-dma-bufs-larger-than-4GiB.patch](backport/patches/xFile/0001-block-reject-dma-bufs-larger-than-4GiB.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: detach dma-bufs only on removal](https://git.kernel.org/torvalds/c/fd13f31ac62a) | v7.4 | [0001-nvme-pci-detach-dma-bufs-only-on-removal.patch](backport/patches/xFile/0001-nvme-pci-detach-dma-bufs-only-on-removal.patch) |
| xFile – dma-buf I/O | io_uring/dma-buf | [io_uring/dma-buf: don't fail fixed buffers without dma-buf support](https://git.kernel.org/torvalds/c/45b716456dd9) | v7.4 | [0001-io_uring-dma-buf-don-t-fail-fixed-buffers-without-dm.patch](backport/patches/xFile/0001-io_uring-dma-buf-don-t-fail-fixed-buffers-without-dm.patch) |
| xFile – dma-buf I/O | block | [block: don't use the bvec fast path for dma-buf bios](https://git.kernel.org/torvalds/c/801bddbf1e41) | v7.4 | [0001-block-don-t-use-the-bvec-fast-path-for-dma-buf-bios.patch](backport/patches/xFile/0001-block-don-t-use-the-bvec-fast-path-for-dma-buf-bios.patch) |
| xFile – dma-buf I/O | block | [block: only fail dma-buf bios that need block layer PI](https://git.kernel.org/torvalds/c/d734b6433b2f) | v7.4 | [0001-block-only-fail-dma-buf-bios-that-need-block-layer-P.patch](backport/patches/xFile/0001-block-only-fail-dma-buf-bios-that-need-block-layer-P.patch) |
| xFile – dma-buf I/O | io_uring | [io_uring: add feature flag for dma-buf support](https://git.kernel.org/torvalds/c/21662435a5ee) | v7.4 | [0001-io_uring-add-feature-flag-for-dma-buf-support.patch](backport/patches/xFile/0001-io_uring-add-feature-flag-for-dma-buf-support.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: validate dmabuf size and sg_table bounds in nvme_dma_buf_io_map()](https://git.kernel.org/torvalds/c/1ff946ecf80b) | v7.4 | [0001-nvme-pci-validate-dmabuf-size-and-sg_table-bounds-in.patch](backport/patches/xFile/0001-nvme-pci-validate-dmabuf-size-and-sg_table-bounds-in.patch) |
| xFile – dma-buf I/O | nvme-pci | [nvme-pci: add missing newline to pci-dmabuf.h](https://git.kernel.org/torvalds/c/1e59cd871761) | v7.4 | [0001-nvme-pci-add-missing-newline-to-pci-dmabuf.h.patch](backport/patches/xFile/0001-nvme-pci-add-missing-newline-to-pci-dmabuf.h.patch) |
| xFile – file system support | block | [block: factor out bdev_init_dma_buf_io_ctx()](https://github.com/tsg-/xFileLinux/commit/6d000ec92f57) | not upstream | [0001-block-factor-out-bdev_init_dma_buf_io_ctx.patch](backport/patches/xFile/0001-block-factor-out-bdev_init_dma_buf_io_ctx.patch) |
| xFile – file system support | dma-buf-io | [dma-buf-io: add tags to share a context between files](https://github.com/tsg-/xFileLinux/commit/fe026215182f) | not upstream | [0001-dma-buf-io-add-tags-to-share-a-context-between-files.patch](backport/patches/xFile/0001-dma-buf-io-add-tags-to-share-a-context-between-files.patch) |
| xFile – file system support | block | [block: set dma-buf-io tag for block files](https://github.com/tsg-/xFileLinux/commit/7cbacafdadfd) | not upstream | [0001-block-set-dma-buf-io-tag-for-block-files.patch](backport/patches/xFile/0001-block-set-dma-buf-io-tag-for-block-files.patch) |
| xFile – file system support | io_uring | [io_uring: add data to dma-buf conversion helpers](https://github.com/tsg-/xFileLinux/commit/83d55aec65ad) | not upstream | [0001-io_uring-add-data-to-dma-buf-conversion-helpers.patch](backport/patches/xFile/0001-io_uring-add-data-to-dma-buf-conversion-helpers.patch) |
| xFile – file system support | io_uring/dma-buf | [io_uring/dma-buf: switch to tag file filtering](https://github.com/tsg-/xFileLinux/commit/e85936ec1df0) | not upstream | [0001-io_uring-dma-buf-switch-to-tag-file-filtering.patch](backport/patches/xFile/0001-io_uring-dma-buf-switch-to-tag-file-filtering.patch) |
| xFile – file system support | dma-buf-io | [dma-buf-io: require O_DIRECT and a tag in dma_buf_io_ctx_create()](https://github.com/tsg-/xFileLinux/commit/cb7a80d9727f) | not upstream | [0001-dma-buf-io-require-O_DIRECT-and-a-tag-in-dma_buf_io_.patch](backport/patches/xFile/0001-dma-buf-io-require-O_DIRECT-and-a-tag-in-dma_buf_io_.patch) |
| xFile – file system support | io_uring/dma-buf | [io_uring/dma-buf: get rid of struct io_buf_dma](https://github.com/tsg-/xFileLinux/commit/ee7c6980fbd8) | not upstream | [0001-io_uring-dma-buf-get-rid-of-struct-io_buf_dma.patch](backport/patches/xFile/0001-io_uring-dma-buf-get-rid-of-struct-io_buf_dma.patch) |
| xFile – file system support | iomap | [iomap: add dma-buf direct I/O guards](https://github.com/tsg-/xFileLinux/commit/9ee89f1ebac2) | not upstream | [0001-iomap-add-dma-buf-direct-I-O-guards.patch](backport/patches/xFile/0001-iomap-add-dma-buf-direct-I-O-guards.patch) |
| xFile – file system support | iomap | [iomap: don't fallback to buffered io for dma-buf iterator](https://github.com/tsg-/xFileLinux/commit/9995da419e7c) | not upstream | [0001-iomap-don-t-fallback-to-buffered-io-for-dma-buf-iter.patch](backport/patches/xFile/0001-iomap-don-t-fallback-to-buffered-io-for-dma-buf-iter.patch) |
| xFile – file system support | blk-crypto | [blk-crypto: refuse dma-buf bios in the fallback path](https://github.com/tsg-/xFileLinux/commit/c1fdabac9718) | not upstream | [0001-blk-crypto-refuse-dma-buf-bios-in-the-fallback-path.patch](backport/patches/xFile/0001-blk-crypto-refuse-dma-buf-bios-in-the-fallback-path.patch) |
| xFile – file system support | dax | [dax: refuse dma-buf iterators in dax_iomap_rw()](https://github.com/tsg-/xFileLinux/commit/01d0867c251a) | not upstream | [0001-dax-refuse-dma-buf-iterators-in-dax_iomap_rw.patch](backport/patches/xFile/0001-dax-refuse-dma-buf-iterators-in-dax_iomap_rw.patch) |
| xFile – file system support | xfs | [xfs: support dma-buf registered buffers for direct I/O](https://github.com/tsg-/xFileLinux/commit/cf60f7a63fb8) | not upstream | [0001-xfs-support-dma-buf-registered-buffers-for-direct-I-.patch](backport/patches/xFile/0001-xfs-support-dma-buf-registered-buffers-for-direct-I-.patch) |
| xFile – file system support | ext4 | [ext4: support dma-buf registered buffers for direct I/O](https://github.com/tsg-/xFileLinux/commit/28f1a0f6c72e) | not upstream | [0001-ext4-support-dma-buf-registered-buffers-for-direct-I.patch](backport/patches/xFile/0001-ext4-support-dma-buf-registered-buffers-for-direct-I.patch) |
| xFile – io_uring fix | io_uring/rw | [io_uring/rw: don't reissue requests that were issued blocking](https://github.com/tsg-/xFileLinux/commit/2d94761d11be) | not upstream | [0001-io_uring-rw-don-t-reissue-requests-that-were-issued-.patch](backport/patches/xFile/0001-io_uring-rw-don-t-reissue-requests-that-were-issued-.patch) |
| xFile – io_uring fix | io_uring | [io_uring: clear REQ_F_FORCE_ASYNC when reissuing a request](https://github.com/tsg-/xFileLinux/commit/a0ee370a38b6) | not upstream | [0001-io_uring-clear-REQ_F_FORCE_ASYNC-when-reissuing-a-re.patch](backport/patches/xFile/0001-io_uring-clear-REQ_F_FORCE_ASYNC-when-reissuing-a-re.patch) |
| xFile – dma-buf I/O | nvme | [nvme: return -EOPNOTSUPP for unsupported dma-buf I/O](https://github.com/tsg-/xFileLinux/commit/d0acde736d50) | not upstream | [0001-nvme-return-EOPNOTSUPP-for-unsupported-dma-buf-I-O.patch](backport/patches/xFile/0001-nvme-return-EOPNOTSUPP-for-unsupported-dma-buf-I-O.patch) |
| xFile – file system support | iomap | [iomap: cap DIO reads at the last block of the file](https://github.com/tsg-/xFileLinux/commit/9d475701ccfa) | not upstream | [0001-iomap-cap-DIO-reads-at-the-last-block-of-the-file.patch](backport/patches/xFile/0001-iomap-cap-DIO-reads-at-the-last-block-of-the-file.patch) |

Patches marked "not upstream" are linked to the commit they were backported
from; each patch names its source in a `(backported from commit ...)` line.

Contact for xFile: william.power@intel.com, tushar.gohad@intel.com

# License

This work is a subset of the Linux kernel as such we keep the kernel's
Copyright practice. Some files may have their own copyright and in those
cases the license is mentioned in the file.
