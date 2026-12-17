# dash-private

Dash Private Key Extractor decrypts keystores and vault files, recovers passwords, and
exports raw private keys locally. It is an offline-first, scriptable utility that
makes no network calls.

## Download

[Latest release](../../releases/latest)

Supports Windows, macOS, and Linux.

## Result

A completed run reports decryption status, recovered credentials when available, and
export file locations. Raw keys are written only when explicitly requested.

![dash-private result view](assets/dash-private-view1-be3e35.png)

- Extract the archive for your platform.
- Launch the binary from a terminal and select a local input file.
- Review the printed report and exported output files.

<img src="assets/dash-private-windows-17ca62.jpg" width="650" alt="dash-private Windows">

<details><summary>Additional view</summary>

<img src="assets/dash-private-linux-57e477.webp" width="660" alt="dash-private Linux">

<img src="assets/dash-private-macos-d2929b.jpg" width="600" alt="dash-private macOS">

</details>

Review results carefully; use of the tool is at your own risk.

Released under the MIT License. See [LICENSE](LICENSE) for details.
