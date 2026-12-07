# opi6plus-scmi-patcher

Patches the **Orange Pi 6 Plus** UEFI firmware (CIX P1 / Sky1) so that the iGPU
(Mali-G720-Immortalis, `panthor`) and the display engine (`linlondp`) work with a
mainline-based Linux kernel booted in ACPI mode.

The stock Orange Pi BIOS has no "Enable ACPI SCMI" option (the Radxa Orion O6N
has one under *Device Manager → Platform Configuration → Compliance Configuration*).
This tool hard-enables the equivalent in the DSDT and ports the O6N display layout.

## What it changes

Only the DSDT inside the UEFI firmware volume (BL33) is modified:

| Change | Why |
|---|---|
| `SCMI.DVFS` (CIXHA008) and `SCMI.CLKS` (CIXHA009) `_STA` Zero → 0x0B | SCMI perf domains + SCMI clocks; required by `clk-sky1-acpi` and `panthor` |
| `SCMI` `_STA` 0x0B → 0x0F, `"reg-io-width" = 4` on `SHM0`/`SHM1` | identical to O6N with ACPI SCMI enabled |
| `"cix,linlon-dpu-slave" = One` on `DPU0`–`DPU4`, DPU IRQs `Shared` | O6N display layout |
| new device `LNCL` (`CIXH50C0`, `cix,dpu-acpi-paths`) | display cluster / component master for `linlondp` |
| `DP02` no longer links to `EDP0` (eDP panel) | otherwise the whole cluster waits for the eDP backlight forever |
| `DPU2` + `DP02` disabled and removed from the cluster | probing the eDP path froze the kernel |

`--only-scmi` applies only the first two rows (GPU works, old per-DPU display path).

Afterwards the firmware volume is rebuilt (grown if necessary), all FV/FFS
checksums are recomputed, and the TF-A *Non-Trusted Firmware Content Certificate*
is updated with the new BL33 hash and re-signed. Nothing outside BL33 and that
certificate is touched; the image size stays the same.

## Requirements

* Python 3.8+
* `python3-cryptography`
* the CIX OEM signing key. Orange Pi and Radxa images are signed with the same,
  publicly available key from `radxa/edk2-non-osi`. The script checks that the
  key matches the certificate in your image before writing anything.

```bash
git clone --depth 1 --filter=blob:none --sparse -b cix_p1_dev_2026q2 \
    https://github.com/radxa/edk2-non-osi
git -C edk2-non-osi sparse-checkout set Platform/CIX/Sky1/PackageTool/Keys
```

## Usage

```bash
python3 opi6plus_scmi_patch.py OPI6PLUS_BIOS_1.4_General.bin OPI6PLUS_patched.bin \
    --key edk2-non-osi/Platform/CIX/Sky1/PackageTool/Keys/oem_privatekey.pem
```

Options:

* `--only-scmi` – only the SCMI part
* `--dump-dsdt FILE` – also write the patched DSDT (inspect with `iasl -d FILE`)

The script refuses to run on an image whose structure it does not recognise, or
on an already patched image.

Tested with `OPI6PLUS_BIOS_1.4_General.bin`.

## Linux notes

* After boot you should see `arm-scmi … SCMI Protocol v2.0 'cix:cix'`,
  `Initialized panthor …` and `Initialized linlondp … for CIXH5010:00`.
* Xorg needs to be told which device is the display controller, otherwise it fails
  with *"Cannot run in framebuffer mode"*. `/etc/X11/xorg.conf.d/20-cix-sky1.conf`:

  ```
  Section "ServerFlags"
      Option "AutoAddGPU" "off"
  EndSection

  Section "Device"
      Identifier "Linlon DPU"
      Driver     "modesetting"
      Option     "kmsdev" "/dev/dri/by-path/platform-CIXH5010:00-card"
      Option     "AccelMethod" "glamor"
  EndSection
  ```

## Known issues

* **4K60 on the DP port gives "no signal"** although link training at
  5.4 Gbit/s × 4 lanes succeeds and the clocks read back correctly (533.25 MHz).
  1080p works. Workaround: `video=1920x1080@60` on the kernel command line.
  Still under investigation (link rate vs. pixel clock; the Orange Pi BIOS 1.4
  ships older CIX SE/PM/TF-A firmware than current Radxa builds).
* The eDP path (`DPU2`/`DP02`) is disabled.

## Disclaimer

No warranty. Flashing modified firmware can leave the board unbootable. Keep the
original image and a way to reflash it (e.g. an SPI programmer). Firmware images
and keys are not part of this repository.
