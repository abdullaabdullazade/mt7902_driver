# MT7902 driver for Linux

[![Build](https://github.com/abdullaabdullazade/mt7902_driver/actions/workflows/build.yml/badge.svg)](https://github.com/abdullaabdullazade/mt7902_driver/actions/workflows/build.yml)

WiFi and Bluetooth for the **MediaTek MT7902** (`14c3:7902`, Filogic 310) on
Linux kernels that do not support it yet. One command, works offline, survives
kernel updates, and removes cleanly.

> **On kernel 7.1 or newer you do not need this.** The card is supported by the
> kernel itself. Check:
>
> ```sh
> modinfo mt7921e | grep -i 7902   # any output = your kernel already supports it
> ```
>
> Running `install.sh` there is harmless: it detects this and installs nothing.

## Install

```sh
git clone https://github.com/abdullaabdullazade/mt7902_driver
cd mt7902_driver
sudo ./install.sh
```

That is all. It installs the build tools and the headers for your running
kernel, builds WiFi and Bluetooth, checks the card actually works, and reboots.
No internet connection is needed during the install — everything it builds is
in this repository.

Works on Debian/Ubuntu and derivatives (Mint, Pop!_OS, Zorin, …), Fedora,
Arch and derivatives (Manjaro, EndeavourOS, CachyOS, …) and openSUSE.

### Options

| Option | What it does |
|---|---|
| `--wifi` / `--bt` | install only WiFi or only Bluetooth |
| `--mt76` | try the newer mt76 driver first (kernel 6.12+) |
| `--no-dkms` | build without DKMS (you rebuild after each kernel update) |
| `--no-reboot` | do not reboot at the end |
| `--clean-firmware` | remove stale firmware copies left by older versions of this installer |
| `--force-custom` | build a driver even on a kernel that supports the card |
| `--upgrade-kernel` | move to a kernel with built-in support instead (see below) |
| `--roam-fix` | only the fix for WiFi dying after roaming ([below](#wifi-dies-after-moving-between-access-points)) |
| `--boot-fix` | only the fix for boots that sometimes hang ([below](#boot-sometimes-hangs-bluetooth-in-the-initramfs)) |

## Uninstall

```sh
sudo ./uninstall.sh            # everything; --wifi / --bt / --roam-fix / --boot-fix / --keep-fw / --no-reboot
```

Removes every driver this repository installs (including ones from older
versions of it) and gives back the distribution's own modules. Files that
belong to a package are never touched.

## Which driver you get

| Your kernel | Driver |
|---|---|
| 7.1 and newer | the kernel's own — nothing is installed |
| 6.12 – 7.0 | `mt7902e`; if it does not work, `mt76` |
| 6.6 – 6.11 | `mt7902e` |
| older than 6.6 | `gen4-mt7902` (vendor driver, often unreliable — upgrading the kernel is better) |

Each driver is checked after loading — the card must be bound, an interface
must appear and the firmware must answer. If not, it is removed again and the
next one is tried, so only one driver is ever left on the system. Everything is
registered with DKMS and rebuilt automatically on kernel updates.

## Tested on

Real card (AzureWave `1a3b:5520`, in an ASUS Vivobook X1605VA) passed through
to a virtual machine of each distribution, with no network other than the card:

| Distribution | Kernel | Driver | WiFi | Bluetooth | Shutdown |
|---|---|---|---|---|---|
| Ubuntu 24.04 | 6.8 | `mt7902e` | ✅ | ✅ | ✅ |
| Ubuntu 24.04 HWE | 7.0 | `mt7902e` | ✅ | ✅ | ✅ |
| Ubuntu 24.04 HWE | 7.0 | `mt76` (`--mt76`) | ✅ | ✅ | ✅ |
| Fedora 43 | 6.17 | `mt7902e` | ✅ | ✅ | ✅ |
| Fedora 43 | 7.2 | built-in | ✅ | ✅ | ✅ |
| Arch Linux (`linux-lts`) | 6.18 | `mt7902e` | ✅ | ✅ | ✅ |
| Arch Linux | 7.2 | built-in | ✅ | ✅ | ✅ |

WiFi = scan on 2.4 and 5 GHz, connect on 5 GHz, ping. Bluetooth = controller up
with firmware 20250826. Every run also covered unloading and reloading the
driver and an uninstall that left the system as it was.

Reported by users on their own machines:

| Who | Machine | Distribution / kernel | Result |
|---|---|---|---|
| [@ljubogdan](https://github.com/abdullaabdullazade/mt7902_driver/issues/10) | ASUS Vivobook Go E1504FA (AzureWave `1a3b:5520`) | Zorin OS 18.1, 7.0 | `mt7902e` and `--mt76` both work, WiFi + Bluetooth; `--mt76` ~140 Mbit/s on 5 GHz (VHT 80); short s2idle suspend resumes fine |
| [@systemModellingMaster](https://github.com/abdullaabdullazade/mt7902_driver/issues/9) | ASUS TUF B650M-E WIFI desktop (`1a3b:6040`) | Ubuntu 24.04, 6.11 | `mt7902e` works once another mt76 USB adapter is unplugged ([below](#another-mediatek-device-is-already-using-mt76)) |
| me | ASUS Vivobook X1605VA | Fedora 43, 7.3 | built-in driver; needed [`--roam-fix`](#wifi-dies-after-moving-between-access-points) at work |

Earlier users also reported WMDM-257AX and AW-XB552NF cards working, and Arch
on 6.18.9.

Not tested yet: long suspend/resume, Secure Boot enrollment — reports welcome.

<details>
<summary>Compared with the previous version of this installer</summary>

Same card, same machines, same kernels:

| | Previous version | This version |
|---|---|---|
| Shutdown on Ubuntu 6.8 | kernel crash, machine hangs | clean |
| Bluetooth on Fedora | did not work | works |
| Bluetooth firmware on Arch | a 2022 build | current (2025) |
| After uninstall | the distribution's firmware was deleted | untouched |
| Install without internet | fell back to a driver that hangs | works |

</details>

## Troubleshooting

**Secure Boot: "Key was rejected by service".** The driver is signed, but your
firmware does not know the key yet. The installer prints the exact
`mokutil --import …` command: run it, reboot, choose *Enroll MOK* in the blue
screen, and enter the password you just set.

**"Your kernel's own modules are missing".** Minimal installs can lack the
kernel's WiFi/Bluetooth base modules. Install the package the message names
(e.g. `kernel-modules` on Fedora, `linux-modules-extra` on Ubuntu) and run the
installer again.

**A 5 GHz network is missing (only 2.4 GHz shows up).** Not the driver: Linux
hides 5 GHz channels your WiFi country does not allow, and Fedora picks that
country from your **timezone** (`/usr/sbin/setregdomain`). Check:

```sh
iw reg get | head -3          # which country is in force
iw list | grep -E '\[(100|149)\]'   # "(disabled)" = those channels are hidden
```

At my office the network also runs on 5 GHz channel 149, but with the
timezone `Asia/Baku` Linux used `AZ`, whose entry in wireless-regdb allows only
channels 36–64. So the laptop never saw it, while Windows (which follows the
country the access point advertises, here `US`) did. Setting the world domain
makes Linux behave the same way — passive scan everywhere, then follow the AP:

```sh
echo COUNTRY=00 | sudo tee /etc/sysconfig/regdomain   # Fedora; survives reboots
sudo iw reg set 00                                     # now
```

Remove the file to go back. Whether your country actually allows a channel is
a legal question this cannot answer for you: wireless-regdb may simply be out
of date, or the channel may really be off-limits where you are. Also check
nothing else forces a country back, e.g. a udev rule running `iw reg set XX`
(`grep -r "reg set" /etc/udev/rules.d`) — one did on my machine.

Once the 5 GHz network shows up, with [`--roam-fix`](#wifi-dies-after-moving-between-access-points)
installed the laptop moves to it on its own. Without it, or to force it,
`nmcli connection modify <name> 802-11-wireless.band a` — but then that
profile fails wherever there is no 5 GHz, and NetworkManager may quietly make
a second profile (`<name> 1`) without the lock. For me 5 GHz took the office
link from 13 to 60–81 Mbit/s and the gateway ping from 33–165 ms to 1–4 ms, and
Bluetooth stopped getting in the way (next entry).

**WiFi slow or stalling while Bluetooth is on (2.4 GHz).** The MT7902 is one
chip with one antenna for both WiFi and Bluetooth; the firmware takes turns
between them. On 5 GHz you will not notice. On a 2.4 GHz-only network, with
Bluetooth audio playing, WiFi gets what is left. It happened to me at work:
office network on 2.4 GHz only, a crowded channel, headphones streaming — `iw
dev <iface> station dump` showed `tx bitrate: 13.0 MBit/s MCS 1` and tens of
thousands of `tx retries`; pages stalled, and turning Bluetooth off brought the
speed straight back. This is the hardware sharing its radio, not a driver bug
(Windows on the same card shares it too, just tuned a little better). What
helps, best first:
- use the 5 GHz network if there is one — and if you think there should be
  one but cannot see it, see the entry above;
- a USB Bluetooth dongle (a few dollars) with the built-in Bluetooth turned
  off: it has its own radio and antenna, so nothing is shared;
- wired headphones, or Bluetooth on only when needed, on 2.4 GHz networks;
- a VPN on top makes it worse: every packet takes a longer trip over the same
  starved link.

**Stuck at 54 Mbit/s.** Check `iw dev <iface> link` first: `20 MHz (no HT)`
means the access point itself runs in legacy 802.11a/g mode, and no driver can
do better on it. Another SSID on the same router may negotiate VHT 80 MHz right
away (thanks [@ljubogdan](https://github.com/abdullaabdullazade/mt7902_driver/issues/10)).

**WiFi dead after a crash.** The card can lock up until it loses power. Shut
down, unplug the charger, hold the power button for 40 seconds, then boot.

**Old firmware.** If you used an older version of this installer, it may have
left firmware copies that hide your distribution's newer ones. `install.sh`
lists them; `sudo ./install.sh --clean-firmware` removes them.

**Reporting a problem.** Attach the installer output, `sudo dmesg`, and the
logs in `/var/lib/mt7902-driver/`.

<details>
<summary>Options of the gen4 vendor driver (kernels older than 6.6 only)</summary>

```sh
sudo modprobe mt7902 init_retry=5 init_delay_ms=5000   # more init retries
sudo modprobe mt7902 disable_rpm=1                     # no runtime power management
sudo modprobe mt7902 cmd_timeout_ms=8000               # longer firmware timeouts
sudo modprobe mt7902 mcu_bypass=1                      # force load an unresponsive card
```

</details>

### Another MediaTek device is already using mt76

Every driver here is built on `mt76`, so installing needs the stock `mt76`
modules unloaded. A second MediaTek device — for example the Xbox Wireless
Adapter (`045e:02fe`, driver `mt76x2u`) — keeps them in use: they cannot be
unloaded, the new driver clashes with their symbols, and if that adapter is
your only connection it is the one that drops. The installer now lists such a
device before touching anything and, if it carries your internet connection,
asks first. Unplug the adapter, install, reboot, plug it back in.
Found and documented by [@systemModellingMaster](https://github.com/abdullaabdullazade/mt7902_driver/issues/9)
— full write-up in [their repository](https://github.com/systemModellingMaster/mt7902-linux-wifi-fix).

### Boot sometimes hangs (Bluetooth in the initramfs)

Some boots stop at the logo; a hard reset then boots fine. The previous boot's
log shows two oopses in the first seconds:

```
$ journalctl -b -1 -k | grep -A8 'BUG:'
BUG: kernel NULL pointer dereference, address: 0000000000000020
Workqueue: hci0 hci_cmd_sync_work [bluetooth]
RIP: 0010:klist_put+0x16/0xb0
 btusb_mtk_reset+0x1e6/0x220 [btusb]
...
BUG: unable to handle page fault ...
 sysfb_disable+0x64/0x90          <- i915 taking over the screen
```

`btusb` was loaded inside the initramfs — an `/etc/modules-load.d` file listing
`btusb`/`btmtk` is enough, dracut copies it in. The root filesystem is not
mounted yet, so `BT_RAM_CODE_MT7902_1_1_hdr.bin` is missing, `btmtk` resets
the chip again and again, and one reset races udev and corrupts the driver
core's device list. Whatever unbinds a device next (here i915) crashes and the
boot hangs. Loaded later by udev, with the firmware in reach, nothing breaks.

```bash
sudo ./install.sh --boot-fix     # builds nothing, no reboot
sudo ./uninstall.sh --boot-fix   # removes it
```

It tells dracut to leave the Bluetooth modules out
(`/etc/dracut.conf.d/mt7902-no-bluetooth.conf`), renames modules-load.d files
that load only `btusb`/`btmtk` to `*.disabled`, and rebuilds the initramfs of
every kernel. Bluetooth still comes up, a second or two later. A plain install
on a kernel with built-in support applies it too. Seen on Fedora 43, 7.3.

### WiFi dies after moving between access points

I hit this on my own laptop (Fedora, kernel 7.3, the kernel's own `mt7921e`).
The WiFi at work has two 2.4 GHz access points with the same name. The laptop
connected, worked for a while, then sat on "connecting" forever. Disconnecting,
turning WiFi off and on, even switching to my phone's hotspot — nothing
connected until I rebooted.

The kernel log shows why. The card roams to the other access point, and from
then on no access point answers, not even the one it was using a second ago:

```
wlo1: disconnect from AP 2e:5a:… for new auth to 36:a4:…
wlo1: send auth to 36:a4:… (try 3/3)
wlo1: authentication with 36:a4:… timed out
wlo1: authentication with 2e:5a:… timed out
wpa_supplicant: Reject scan trigger since one is already pending
```

Two weeks of my logs had over 100 of these across 8 access points, my phone
among them — so it is the card, not the network: after the roam its firmware
stops transmitting. Same as [openwrt/mt76#1167](https://github.com/openwrt/mt76/issues/1167)
(still open; [#1115](https://github.com/openwrt/mt76/issues/1115) for 2.4 GHz).
Only reloading the driver brings it back. Windows on the same laptop, with
MediaTek's own driver, never had it.

```sh
sudo ./install.sh --roam-fix     # builds nothing, no reboot
journalctl -t mt7902-no-roam -t mt7902-smart-roam -t mt7902-wifi-watchdog   # what it did
sudo ./uninstall.sh --roam-fix   # removes it
```

It does four things:

1. **No roaming in place.** A NetworkManager hook keeps the connection on the
   access point it joined and turns off background scanning. The roam is what
   hangs the firmware, so it never happens.
2. **Moving to a stronger AP the safe way.** Staying on one AP has its own
   problem: walk to another room and the signal gets weak. So a small service
   checks the averaged signal every 15 seconds, and when it stays at -72 dBm
   or below for three checks in a row and the same network has an AP at least
   10 dB stronger (and no weaker than -70 dBm), it reconnects to that AP — a fresh connection, during which NetworkManager also resets the
   interface — instead of roaming. That is a gap of about 7 seconds, where
   Windows roams without one, but only when the signal really is weak. It
   waits 2 minutes before the next move, so it does not bounce between two
   APs, and stays within the band the profile is locked to (`802-11-wireless.band`).
   It also prefers 5 GHz: on 2.4 GHz, if the same network has a 5 GHz AP at
   -72 dBm or better, it moves there (checked every 2 minutes), because on
   2.4 GHz WiFi shares the radio with Bluetooth and the channels are crowded.
   For me that took the link from 13 to 60–80 Mbit/s with nothing to do by
   hand. On 5 GHz it falls back to 2.4 GHz only below -78 dBm
   (`LEAVE_5GHZ_BELOW`): the first version left 5 GHz at -72 for a 2.4 GHz AP
   at -60, then the 5 GHz rule pulled it straight back — a move every two
   minutes, each a few seconds offline. The gap between leaving (-78) and
   returning (-72) stops that, and as a last guard, moving back to the AP it
   just left within 15 minutes pauses all moves for 30 minutes
   (`FLAP_WINDOW`, `FLAP_PAUSE`). `PREFER_5GHZ=0` turns 5 GHz preference off,
   `PREFER_5GHZ_MIN` sets the floor. While a Bluetooth device is connected
   (headphones, usually) both limits move down together: it moves to 5 GHz
   from -76 dBm (`BT_PREFER_5GHZ_MIN`) and stays there down to -82 dBm
   (`BT_LEAVE_5GHZ_BELOW`). On 2.4 GHz Bluetooth takes WiFi's airtime, so a
   weaker 5 GHz link is the better deal, and falling back to 2.4 GHz would put
   WiFi right where Bluetooth is. The gap stays 6 dB either way. It never touches a connection younger than two checks
   (`STABLE_CHECKS`), so it cannot fight NetworkManager or a manual switch.

   To choose yourself, run `mt7902-band`:

   ```
   $ mt7902-band
   Network: office   Now on: 2.4 GHz (2437 MHz), -71 dBm   Mode: Auto

     1) 2.4 GHz   (works further away, shares the radio with Bluetooth)
     2) 5 GHz     (faster, no Bluetooth interference, shorter range)
     3) Auto      (5 GHz when usable, otherwise 2.4 GHz)
   Choose [1-3]:
   ```

   or `mt7902-band 24`, `mt7902-band 5`, `mt7902-band auto`,
   `mt7902-band status`. It locks the current network's profile to that band
   and reconnects; smart roaming then stays within it. It checks the band is
   actually there first, and falls back to Auto if the connection fails, so
   you are not left offline. The thresholds are environment variables in
   `/etc/systemd/system/mt7902-smart-roam.service`
   (`WEAK`, `WEAK_CHECKS`, `MIN_TARGET`, `BETTER_BY`, `CHECK`, `SCAN_GAP`,
   `SWITCH_GAP`, `PREFER_5GHZ`, `PREFER_5GHZ_MIN`, `SCAN_GAP_5GHZ`;
   `DRY_RUN=1` only logs). The first version acted on a single
   bogus `-100 dBm` reading and moved me to a weaker AP for a 13-second gap;
   that is why it now averages, waits for three readings and has a floor.
3. **Recovering if it hangs anyway.** A watchdog reloads the driver after 3
   timeouts in 90 seconds — WiFi is back in about 20 seconds instead of a reboot.
4. **Undoing what undoes the fix.** A self-check every 2 minutes repairs two
   things that silently broke it on my laptop. NetworkManager had made a
   second profile for the office network (`<name> 1`) after the original,
   locked to 5 GHz, could not connect — so the laptop sat on 2.4 GHz and
   Bluetooth headphones knocked WiFi out again. The check turns autoconnect
   off on such duplicates (nothing is deleted) and drops the band lock on the
   original, since 5 GHz is now preferred anyway. And a udev rule forcing a
   country (`iw reg set XX`) undid the world domain from
   [the 5 GHz entry](#troubleshooting) at every boot; if
   `/etc/sysconfig/regdomain` sets a `COUNTRY`, such a rule is renamed to
   `*.disabled-by-mt7902`, effective at the next boot. It never changes the
   regulatory domain of a running system: while testing, switching the
   country back and forth left the kernel with 5 GHz disabled until the WiFi
   modules were reloaded. It stays silent unless it fixes something
   (`journalctl -t mt7902-wifi-health`); `FIX_DUPLICATES=0` turns the profile
   part off.

Works with every driver here and the kernel's own; it needs NetworkManager
with wpa_supplicant (not `iwd`). If 2.4 GHz still fails, try with Bluetooth
off: on 2.4 GHz the two share the radio (see
[above](#troubleshooting), "WiFi slow or stalling while Bluetooth is on").

First full day at my office (two 2.4 GHz APs, 2026-12-15): no firmware hang
and no auth timeouts; a reconnect takes about 7 s. Reports from other multi-AP sites welcome.

## Moving to a kernel with built-in support

| Distribution | How to get 7.1 or newer |
|---|---|
| Arch, openSUSE Tumbleweed | `sudo pacman -Syu` / `sudo zypper dup` |
| Fedora | `sudo dnf upgrade --refresh` |
| Ubuntu / Debian | a newer release, or `sudo ./install.sh --upgrade-kernel` |

`--upgrade-kernel` installs an unsigned mainline kernel on Debian/Ubuntu: it
does not boot with Secure Boot (the installer checks and refuses), and you
update it yourself. On the new kernel, run `sudo ./uninstall.sh` once and
reboot; the built-in driver then takes over.

## What is inside

```
install.sh, uninstall.sh   the installer
firmware/                  MT7902 WiFi + Bluetooth firmware, identical to linux-firmware
mt7902/                    mt7902e — default WiFi driver, with the fixes below
mt76/                      mt76 — newer WiFi driver for 6.12+
gen4-mt7902/               vendor WiFi driver, last resort
roam-fix/                  --roam-fix: no-roam hook, smart roaming, driver watchdog
bluetooth-dkms/            builds Bluetooth for each kernel through DKMS
mt7902_temp/               Bluetooth sources per kernel version
```

<details>
<summary>Fixes carried in <code>mt7902/</code></summary>

| Fix | Source |
|---|---|
| Associate on kernels before 6.15 (`error -22`) | community, hmtheboy154/mt7902 #16 / #22 |
| No crash at shutdown on kernels before 6.9 | community, Payton9000/mt7902 |
| Builds on kernel 6.11 | this repository |
| `disable_aspm` works again | Linux mainline `2dd788562234` |
| Fewer 4-way handshake timeouts | wireless tree `6f591a4bb5d9` |
| No deadlock on suspend/resume | wireless tree `0e6472108d51`, `3dcb98c5cb51` |
| PCIe reset error check | wireless tree `75673ab3c0e4` |
| ACPI SAR fixes (slow 5 GHz on some ASUS laptops) | mainline `45f53d98cbaa`, `af97bf5a7e72`, `7825de3f75d1` |
| Validate firmware country records | mainline `9417c5818a01`, `1a296bfd3e77` |

Bluetooth also gets every MT7902 USB ID the mainline kernel knows
(`0489:e156`, `0e8d:1ede`, `13d3:3579/3580/3594/3596`).

</details>

A weekly workflow keeps `mt76/` and the Bluetooth sources in sync with their
upstreams through a single pull request, and every change is built against
Ubuntu 6.8, 6.11, 6.14, 6.17 and 7.0 before it is merged.

## Credits

Built on the work of [hmtheboy154](https://github.com/hmtheboy154) (mt7902e and
gen4 drivers), [morrownr](https://github.com/morrownr/mt76) (mt76),
[OnlineLearningTutorials](https://github.com/OnlineLearningTutorials/mt7902_temp)
(Bluetooth), MediaTek's upstream MT7902 work, and the community fixes listed
above. Discussion: [Discord](https://discord.gg/JGhjAxEFhz).

## License

GPL-2.0 for the drivers (see each directory). Firmware: `firmware/LICENSE.mediatek`.
