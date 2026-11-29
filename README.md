# 🛡️ ESP32 Bluetooth Scanner

## Overview

This project implements a highly efficient, **stateful**, and **security-oriented** Bluetooth Classic (BT) scanner using the **ESP32** development board.

Unlike standard Bluetooth discovery tools, this scanner actively analyzes incoming radio frequency (RF) data to build persistent profiles for nearby devices, enabling environmental awareness and automated threat scoring. All functions are **passive** and non-intrusive.

---

## ⚙️ Hardware and Prerequisites

* **Hardware:** Any standard **ESP32 Development Board** (e.g., ESP32-WROOM-32).
* **Software:** Arduino IDE with the ESP32 core installed.
* **Libraries:** Requires the built-in **`BluetoothSerial.h`** library.

---

## 🛠️ Configuration and Calibration

To achieve accurate distance estimation, you may need to tune the following constants in the code:

```cpp
// RSSI at 1 meter (Calibration Constant, R_SSI_0)
const int DIST_DEFAULT_RSSI = -50; 

// Path Loss Exponent (n): 
// 2.0 = Open field
// 3.0 - 4.0 = Indoors (accounting for walls, furniture)
const float PATH_LOSS = 2.0; 
```

---

## 📝 Usage

1.  Open the `.ino` file in the Arduino IDE.
2.  Select your ESP32 board and port.
3.  Upload the sketch.
4.  Open the Serial Monitor (set to **115200 baud**).
5.  The scanner will output a full analytical summary every 4 seconds.

### Example Output

```
====================================
 ESP32 Advanced Bluetooth Scanner by OCSALY.COM / TYPHONISK
Advanced Security Version (Passive Recon)
====================================
Scanner is ready.

[SCAN] Starting asynchronous discovery...
[+] Detected :MyPhone | MAC: E0:5F:45:AB:CD:EF | RSSI -62
Scan cycle finished. 3 device events processed.

================ DEVICE SUMMARY ==============
------------------YIPPEEEEEEEEEE---------------------
Name:                     MyPhone
MAC:                      E0:5F:45:AB:CD:EF
Vendor:                   Apple inc
RSSI:                     -62
Distance ~:               3.16 m
Stability:                5
Threat Score:             0
Last Seen:                5 sec
------------------YIPPEEEEEEEEEE---------------------
Name:                     (Hidden)
MAC:                      00:00:00:00:00:00
Vendor:                   Unknown Vendor
RSSI:                     -48
Distance ~:               0.80 m
Stability:                1
Threat Score:             8   <-- HIGH PRIORITY
Last Seen:                1 sec

======================END================
```

***
*Created by Typhoniks - https://ocsaly.com


---

## Learn hardware and wireless security hands-on

This project comes from what we teach at **[Ocsaly Academy](https://ocsaly.com/?utm_source=github&utm_medium=readme&utm_campaign=repos&utm_content=btscan_footer)**: practical courses on ethical hacking, radio and car hacking, built around small do-it-yourself tools like this one. **[See the courses](https://ocsaly.com/courses/?utm_source=github&utm_medium=readme&utm_campaign=repos&utm_content=btscan_courses)**
