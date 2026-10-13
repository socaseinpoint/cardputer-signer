// deadhand: personal settings. Edit, rebuild, flash.
// The check interval and grace period are NOT here: the host sends them (deadhand run --interval/--grace),
// because the host must agree with what the device signs.
#pragma once

#define DH_BLE_NAME        "Cardputer-deadhand"
#define DH_DEFAULT_ID      "deadhand"        // label inside every pulse; the host can override it (--id)

#define DH_BRIGHTNESS      128               // 0..255
#define DH_SOUND           true              // false = silent device
#define DH_VOLUME          160               // 0..255

// Beep when this many seconds are left. 0 = at expiry (a longer tone). Keep the list short and descending.
static const int DH_WARN_AT_S[] = {300, 60, 10, 0};
#define DH_WARN_COLOR_S    300               // plate turns orange when this many seconds are left
#define DH_GRACE_BEEP_S    10                // while in the grace period, blip every N seconds (0 = off)

#define DH_PRESS_LOCKOUT_MS 800              // ignore a second press right after a pulse
