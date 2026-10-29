# Build products not stored here

The kernel objects (`.o`) and modules (`.ko`) that the shipped-module comparisons read are not stored in this repository. Up to release v1.2.0 they were; they are rebuildable from public packages and take about 1.1 GB. `build-products.sha256` lists the SHA-256 of 1,380 of them as stored in v1.2.0, the files a rebuilt or downloaded copy can be compared with byte for byte.

- `results/s26/`: Amazon Linux 2023 x86-64 design draw. The reference objects are rebuilt with `results/s44/s26_rebuild.py`, and their hashes are listed. Its control found 1,302 of 1,304 rebuilt references byte-identical to the copies the run kept (`results/s44/s26re-control.txt`). The two that differ, and so will not match their listed hashes, are `kheaders.o`, the kernel's embedded header archive, in the two CVE-2025-39677 packages, which holds no livepatch code. The `.ko` files that v1.2.0 stored under `keep/` were built locally during that run, not taken from Amazon's packages, so they are not listed. The shipped modules come from the `kernel-livepatch` packages named below, and the results that read them are the `results/s44/` re-scores (`results/s44/S26-KEEP-OVERWRITE.md`).
- `results/s34/`: OpenAnolis 7.7 kernel hotfixes. The modules are those shipped in the `kernel-hotfix` packages named below; the reference objects are rebuilt from each package's source with gcc 4.8.5-44.0.1 as `preregistration/S34-shipped-anolis.md` states, and scored with `scoring/score_s34.py`. Both are listed.

Every result file computed from these objects stays in `results/` (`result.json`, `build.log`, the `v14.json` reports under `keep/`, and the `results/s44/` re-scores).

| Study | Package | Modules (`.ko`) stored in v1.2.0 | Reference objects (`.o`) |
| --- | --- | --- | --- |
| `s26` | `kernel-livepatch-6.1.112-124.190` | 2 | 2 |
| `s26` | `kernel-livepatch-6.1.115-126.197` | 1 | 1 |
| `s26` | `kernel-livepatch-6.1.127-135.201` | 1 | 1 |
| `s26` | `kernel-livepatch-6.1.128-136.201` | 1 | 1 |
| `s26` | `kernel-livepatch-6.1.131-143.221` | 1 | 1 |
| `s26` | `kernel-livepatch-6.1.164-196.303` | 2 | 6 |
| `s26` | `kernel-livepatch-6.1.19-30.43` | 2 | 5 |
| `s26` | `kernel-livepatch-6.1.56-82.125` | 2 | 2 |
| `s26` | `kernel-livepatch-6.1.94-99.176` | 2 | 2 |
| `s26` | `kernel-livepatch-6.12.29-33.102` | 1 | 1 |
| `s26` | `kernel-livepatch-6.12.35-55.103` | 1 | 608 |
| `s26` | `kernel-livepatch-6.12.40-64.114` | 1 | 608 |
| `s26` | `kernel-livepatch-6.12.68-92.122` | 2 | 7 |
| `s26` | `kernel-livepatch-6.12.83-111.159` | 1 | 4 |
| `s26` | `kernel-livepatch-6.12.92-122.168` | 4 | 4 |
| `s26` | `kernel-livepatch-6.12.94-123.174` | 4 | 4 |
| `s26` | `kernel-livepatch-6.12.94-123.190` | 4 | 4 |
| `s26` | `kernel-livepatch-6.12.94-123.192` | 4 | 4 |
| `s26` | `kernel-livepatch-6.18.20-20.229` | 2 | 8 |
| `s26` | `kernel-livepatch-6.18.25-52.107` | 1 | 4 |
| `s26` | `kernel-livepatch-6.18.30-61.119` | 1 | 1 |
| `s26` | `kernel-livepatch-6.18.33-63.124` | 1 | 1 |
| `s26` | `kernel-livepatch-6.18.35-68.127` | 1 | 1 |
| `s26` | `kernel-livepatch-6.18.35-68.129` | 4 | 4 |
| `s26` | `kernel-livepatch-6.18.36-69.138` | 4 | 4 |
| `s26` | `kernel-livepatch-6.18.39-79.141` | 4 | 4 |
| `s26` | `kernel-livepatch-6.18.48-107.148` | 2 | 2 |
| `s26` | `kernel-livepatch-6.18.8-9.213` | 2 | 8 |
| `s34` | `kernel-hotfix-16349694-4.19.91-27.1-1.0-20240415183156.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-25.6-1.0-20230327221656.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-25.7-1.0-20230327165233.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-25.7-1.0-20230327222254.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-25.8-1.0-20230327165945.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-25.8-1.0-20230327222849.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26-1.0-20230327174446.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26-1.0-20230327223446.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.1-1.0-20230327175204.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.1-1.0-20230327224047.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.2-1.0-20230327175925.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.2-1.0-20230327224827.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.3-1.0-20230327180635.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.3-1.0-20230327225424.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.4-1.0-20230327213618.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.4-1.0-20230327230023.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.5-1.0-20230327214217.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-26.6-1.0-20230327214942.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-27-1.0-20230327215657.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-0461-4.19.91-27.1-1.0-20230327220413.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35001-4.19.91-24.8-1.0-20230712102133.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35001-4.19.91-25.2-1.0-20230712114033.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-24.8-1.0-20230627153618.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25-1.0-20230627195453.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25.2-1.0-20230627170545.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25.3-1.0-20230627172607.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25.6-1.0-20230627174542.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25.7-1.0-20230627182949.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-25.8-1.0-20230627190947.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26-1.0-20230628002403.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.1-1.0-20230627201652.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.2-1.0-20230627205453.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.3-1.0-20230627213152.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.4-1.0-20230627220159.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.5-1.0-20230627224357.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-26.6-1.0-20230627233359.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-27-1.0-20230628024608.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-27.1-1.0-20230628011503.an7.x86_64` | 1 | 1 |
| `s34` | `kernel-hotfix-CVE-2023-35788-4.19.91-27.2-1.0-20230628020408.an7.x86_64` | 1 | 1 |
