# WinLeapgrade

Upgrade old Windows straight to a much newer one, and keep your files, settings, programs and accounts.

For example: Windows 2000 to Windows 10, or Windows XP x64 to Windows 11.

WinLeapgrade is one Python script. It makes a patched copy of a Windows ISO that you already have. **No Windows files or ISOs are included here.**

> [!WARNING]
> This is an unofficial, experimental project. Back up everything first, and try it in a virtual machine before using it on a real PC.

## Upgrade paths

✅ worked in a virtual machine · 🟡 enabled, but not confirmed by a test · — not available

### 32-bit (x86)

| Upgrade to | From 2000 SP4 | From XP SP3 | From Vista SP1/SP2 |
|---|:---:|:---:|:---:|
| Vista SP2 | ✅ | Already supported by Microsoft | — |
| 7 SP1 | ✅ | ✅ | ✅ |
| 8 | ✅ | ✅ | ✅ |
| 8.1 with Update | ✅ | ✅ | ✅ |
| 10 version 1507 | ✅ | ✅ | ✅ |
| 10 version 1511 | 🟡 | ✅ | ✅ |
| 10 version 1607 | ✅ | ✅ | ✅ |
| 10 version 1703 | 🟡 | ✅ | 🟡 |
| 10 version 1709 | 🟡 | ✅ | ✅ |
| 10 version 1803 | ✅ | 🟡 | ✅ |
| 10 version 1809 | ✅ | 🟡 | 🟡 |
| 10 version 1903 | 🟡 | ✅ | ✅ |
| 10 version 2004 | ✅ | 🟡 | 🟡 |
| 10 build 21390 (preview) | 🟡 | ✅ | ✅ |

Windows 7 SP1 also accepts XP SP2.

### 64-bit (x64)

| Upgrade to | From XP x64 SP2 | From Vista x64 SP1/SP2 | From 7 x64 SP1 |
|---|:---:|:---:|:---:|
| 8 | ✅ | 🟡 | Already supported by Microsoft |
| 8.1 with Update | ✅ | 🟡 | Not changed |
| 10 version 1507 | ✅ | ✅ | Already supported by Microsoft |
| 10 version 1511 | ✅ | ✅ | Already supported by Microsoft |
| 10 version 1607 | ✅ | ✅ | Already supported by Microsoft |
| 10 version 1703 | ✅ | ✅ | Already supported by Microsoft |
| 10 version 1709 | ✅ | 🟡 | Already supported by Microsoft |
| 10 version 1803 | ✅ | 🟡 | Already supported by Microsoft |
| 10 version 1809 | ✅ | ✅ | Already supported by Microsoft |
| 10 version 1903 | ✅ | 🟡 | Already supported by Microsoft |
| 10 version 2004 | ✅ | ✅ | Already supported by Microsoft |
| 10 build 21390 (preview) | ✅ | ✅ | Not changed |
| 11 version 21H2 | ✅ | ✅ | ✅ |
| 11 version 23H2 | ✅ | ✅ | ✅ |
| 11 version 26H2 | ✅ | ✅ | ✅ |
| 11 version 27H2 (preview) | ✅ | ✅ | ✅ |

32-bit Windows can only be upgraded with a 32-bit ISO, and 64-bit Windows with a 64-bit ISO.

On Windows 11, the checks for TPM, Secure Boot, UEFI, memory, processor and disk size are removed too. Versions 26H2 and 27H2 still need a processor with SSE4.2 and POPCNT.

## What you need

- [Python](https://www.python.org/downloads/) 3.8 or newer. Nothing else to install.
- An original ISO of the Windows you want to upgrade to. See [Languages](#languages) if it isn't English.
- Free disk space for a second copy of that ISO.
- For most versions, one or more extra ISOs. The script borrows older setup parts from them:

| Upgrade to | Extra ISOs |
|---|---|
| Vista SP2 | None |
| 7 SP1, 8 | None |
| 8.1, 10 versions 1507 and 1511 | `--win8` |
| 10 version 1607 and later | `--win8` and `--win10` |
| 11 versions 21H2, 23H2 and 26H2 | `--win8` and `--win10` |
| 11 version 27H2 | `--win8`, `--win10` and `--win11` |
| 32-bit 7, 8, 8.1 or 10, from Windows 2000 | Also add `--vista` |

| Option | Which ISO |
|---|---|
| `--vista` | Windows Vista SP2 x86 |
| `--win8` | Windows 8 (not 8.1), x86 or x64 |
| `--win10` | Windows 10 version 1511 (April 2016), x86 or x64 to match your ISO |
| `--win11` | Windows 11 version 26H2 x64 (build 26300.9457) |

<details>
<summary>Exact ISO versions that were used</summary>

The script is made for these releases, all in English. Other editions of the same release usually work too. It refuses builds that it doesn't know.

| Windows | Release |
|---|---|
| 8 | Original 9200 release, with Windows 8 and 8 Pro |
| 8.1 | "with Update" from 2014, with Windows 8.1 and 8.1 Pro |
| 10 version 1507 | July 2015 |
| 10 version 1511 | April 2016 |
| 10 version 1607 | January 2017 |
| 10 version 1703 | July 2017 |
| 10 version 1709 | December 2017 |
| 10 version 1803 | August 2019 |
| 10 version 1809 | May 2021 |
| 10 version 1903 | July 2020 |
| 10 version 2004 | April 2021 |
| 11 version 21H2 | Build 22000.194, consumer editions |
| 11 version 23H2 | Build 22631.2861, consumer editions |
| 11 version 26H2 | Build 26300.9457 |
| 11 version 27H2 | Build 29728.1002, business editions |

</details>

## Languages

All upgrades were tested with English ISOs. Other languages of the same releases should work, because Windows keeps most of its text in separate files, but they are **untested**.

- To keep everything, use an ISO in the same language as your old Windows.
- For Windows 10 version 1607 and later, and Windows 11, the `--win10` ISO must be in the same language as your ISO.
- For Windows 11 version 27H2, the `--win11` ISO must be too.
- The `--win8` and `--vista` ISOs can be in any language.

The script checks the original bytes before each change. If something doesn't match, it stops and writes no ISO.

## How to use

**1.** Download [`patch_setup.py`](patch_setup.py) and put it in a folder with your ISOs.

**2.** Open a terminal in that folder and make the patched ISO. Your original ISO is only read, never changed.

Windows 7, for upgrading from XP:

```
python patch_setup.py win7.iso win7_patched.iso
```

Windows 7, for upgrading from Windows 2000 too:

```
python patch_setup.py win7.iso win7_patched.iso --vista vista.iso
```

Windows 10 version 2004:

```
python patch_setup.py win10_2004.iso win10_patched.iso --win8 win8.iso --win10 win10_1511.iso
```

Windows 11 version 23H2:

```
python patch_setup.py win11_23h2.iso win11_patched.iso --win8 win8.iso --win10 win10_1511.iso
```

Windows 11 version 27H2:

```
python patch_setup.py win11_27h2.iso win11_patched.iso --win8 win8.iso --win10 win10_1511.iso --win11 win11_26h2.iso
```

**3.** Start the old Windows, insert the patched disc and run `setup.exe` from it.

**4.** Choose the upgrade that keeps files, settings and programs, then follow the steps. The PC restarts several times.

To only see what would be changed, use `--list` in place of the output name. For all options, use `python patch_setup.py -h`.

## Good to know

- You need your own licence and product key. WinLeapgrade doesn't change activation.
- If Windows 7 isn't activated, Windows 11 setup asks for a product key.
- Windows 10 S and the "Cloud" editions don't work, because they only run signed programs.
- From Windows 7 to 11, settings for offline files, Windows Search, paired devices and the routing server aren't carried over.
- Old drivers and programs may not work on the newer Windows.
- You can also start a PC from a patched disc for a clean install. This was tested with the Windows 11 discs only.
- When you start a PC from the 27H2 disc, setup may warn that a drive under 52 GB is too small. Click **Next** and it still installs.
- Tests ran in VirtualBox without a network. Some ran on builds slightly older than the current script.

## Building the helper

You don't need this to use the script. The patched setup uses a small helper DLL that is already built into `patch_setup.py`. Its source is in [`helper`](helper). To rebuild it, run `helper\build.cmd` (needs the Visual Studio 2019 C++ tools), then `python helper\embed.py`.

## Licence

[MIT](LICENSE). This covers the code here, not Windows or anything taken from your ISOs.

## Disclaimer

Not affiliated with or endorsed by Microsoft. Windows is a trademark of Microsoft. Use it at your own risk.
