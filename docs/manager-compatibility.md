# Manager compatibility review

The following upstream Android manager metadata was inspected on 2026-12-27. This is a source-level review of package visibility and UI selection, **not** a claim that a particular kernel module or privileged integration works.

| Manager | Upstream revision | Default package / namespace | min / target SDK |
| --- | --- | --- | --- |
| KernelSU | [11cfc23](https://github.com/tiann/KernelSU/tree/11cfc23265e6ba30b03134492932e062aed378ba) | `me.weishu.kernelsu` | 31 / 37 |
| KernelSU Next | [3ca6d85](https://github.com/KernelSU-Next/KernelSU-Next/tree/3ca6d85e64e1f3ccffbc6340f90d25e6ae01fad3) | `com.rifsxd.ksunext` (namespace) | 26 / 36 |
| BakaSU / ReSukiSU | [591cb52](https://github.com/Baka-SU/BakaSU/tree/591cb52819a0c2fb5f4e3d1cf239eba5a201a842) | `com.resukisu.resukisu` (default; legacy `org.bakasu.bakasu` remains in the selector) | 26 / 37 |
| KazeSU | [27fdef4](https://github.com/kilvz/KazeSU/tree/27fdef434b4abde3cbd4bedebd13ae3d4064c669) | `com.kazesu.manager` | 24 / 37 |

Sources: each repository's manager module and root manager Gradle build. Some projects expose configurable package names, PR or debug variants; they are not automatically trustworthy solely by name or label. Select custom packages explicitly and verify their source and identity separately.

## Non-privileged application improvements

- KernelSU Next has an explicit manager selector entry rather than only auto-detection or a custom pick.
- KazeSU is explicitly listed in Android package visibility queries.
- Installed-app enumeration and label loading happen off the UI thread; the picker displays loading and failure states.
- List rows are recycled, visible icons use a bounded cache, and search keys are precomputed with a locale-stable normalization.

Native binaries, exploit methods, kernel module behavior and root handoff scripts have not been changed. Actual on-device compatibility, launch latency and error rates require Android SDK and authorized hardware tests; no performance numbers are claimed.
