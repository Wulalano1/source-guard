# mobsfscan 移动端规则

本目录保留 [MobSF/mobsfscan 1.2.0](https://github.com/MobSF/mobsfscan/tree/e48f780d04c4fdd38ec07c1de3d2210513f48ecd) 的 9 条 Android 规则。上游提交为 `e48f780d04c4fdd38ec07c1de3d2210513f48ecd`。

作者为 Ajin Abraham。版权归 Ajin Abraham、OpenSecurity 及相应权利人所有，见[上游版权声明](https://github.com/MobSF/mobsfscan/blob/e48f780d04c4fdd38ec07c1de3d2210513f48ecd/mobsfscan/__init__.py)。上游[包元数据](https://github.com/MobSF/mobsfscan/blob/e48f780d04c4fdd38ec07c1de3d2210513f48ecd/setup.py)标明 LGPL-3.0-or-later。本目录随附上游原版 [LGPL 第 3 版](LICENSE)及其引用的 [GPL 第 3 版](COPYING)，后者取自 [GNU GCC 发行版的 COPYING3](https://github.com/gcc-mirror/gcc/blob/releases/gcc-14.2.0/COPYING3)。再分发本规则子集时请保留版权声明、变更说明和许可证正文。

## 来源与变更

2026-12-16，Source Guard 从[上游规则目录](https://github.com/MobSF/mobsfscan/tree/e48f780d04c4fdd38ec07c1de3d2210513f48ecd/mobsfscan/rules/semgrep)的以下文件提取规则，将 YAML 转为 JSON。以原始 `id` 为键，保留 `languages`、`patterns`、`severity`，将 `metadata.cwe` 移到 `cwe`。省略原始提示文案和其余元数据，匹配条件保持原样。

| 上游相对路径 | 选用的规则 ID |
| --- | --- |
| `java/webview/webview_mixed_content.yaml` | `webview_mixed_content` |
| `java/webview/webview_ignore_ssl_errors.yaml` | `ignore_ssl_certificate_errors` |
| `java/android/word_readable_writable.yaml` | `world_readable`、`world_writeable` |
| `kotlin/webview.yaml` | `android_kotlin_webview_allow_file_from_url`、`android_kotlin_webview_ignore_ssl`、`android_kotlin_webview_mixed_content` |
| `kotlin/android.yaml` | `android_kotlin_world_readable`、`android_kotlin_world_writable` |

`rules.json` 的 SHA-256 为 `97056ef73d85ca1e3467b43ec6d4f1f2154e9e772d144cc1f50f5f093d1cb520`（UTF-8，LF 换行）。
