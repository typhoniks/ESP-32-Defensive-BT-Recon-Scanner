/*
 * Project: Advanced Defensive Bluetooth Recon Scanner for ESP32
 * Author: Oxalate Academy / TYPHONISK (OCSALY.COM)
 * Description: This scanner uses Bluetooth Classic (BT) on the ESP32 to passively
 * monitor and analyze nearby devices. It goes beyond simple discovery by
 * calculating approximate distance, tracking signal stability, assigning a
 * 'Threat Score', and providing vendor identification.
 *
 * Architecture: Stateful analysis using an asynchronous callback mechanism (cb)
 * to maintain high efficiency and non-blocking performance.
 *
 * Requirements: ESP32 board, Arduino IDE with ESP32 core, BluetoothSerial library.
 */

#include "BluetoothSerial.h"
#include <vector>
#include <algorithm>
#include <map>
#include <math.h>

// Initialize the Bluetooth Serial object
BluetoothSerial SerialBT;

// ===============================
// CONFIGURATION (Tuning Parameters)
// ===============================
const int MAX_DEVICES = 30;
// RSSI at 1 meter (R_SSI_0) - crucial for distance calibration
const int DIST_DEFAULT_RSSI = -50; 
// Path Loss Exponent (n): 2.0 = open space, 3.0 to 4.0 = indoor environments
const float PATH_LOSS = 2.0; 

// ===============================
// DEVICE DATA STRUCTURE (The Stateful Profile)
// ===============================
struct BTDeviceInfo {
  String name; // e.g., "John's iPhone"
  String mac;
  int rssi; // Signal strength in dBm (negative integer)
  float distance; // Approximate distance in meters
  unsigned long lastSeen; // millis() timestamp of last detection
  int stability; // Tracks signal consistency (fixed vs. moving)
  int threatScore; // Metric calculated based on anonymity, proximity, and stability
};

// Storage: Vector of device profiles
std::vector<BTDeviceInfo> devices;

// ===============================
// UTILITY FUNCTIONS
// ===============================

/**
 * @brief Performs a simple OUI (Organizationally Unique Identifier) lookup.
 * @param mac The full MAC address string.
 * @return Manufacturer name based on the first 6 hex digits.
 */
String getVendorFromMAC(const String &mac) {
  if (mac.startsWith("A4:CF:12")) return "Espressif - ESP32";
  if (mac.startsWith("FC:58:FA")) return "Xiaomi";
  if (mac.startsWith("E0:5F:45")) return "Apple inc";
  return "Unknown Vendor";
}

/**
 * @brief Checks if a MAC address profile already exists in the vector.
 * @param mac The MAC address to check.
 * @return True if found, false otherwise.
 */
bool exists(const String &mac){
  for(auto &d : devices) if (d.mac == mac) return true;
  return false;
}

/**
 * @brief Estimates distance using the Log-Distance Path Loss Model.
 * @param rssi Current RSSI value from the advertising packet.
 * @return Approximate distance in meters.
 */
float estimateDistance(int rssi) {
  // Formula: d = 10^((R_SSI_0 - R_SSI) / (10 * n))
  return pow(10.0, (DIST_DEFAULT_RSSI - rssi) / (10.0 * PATH_LOSS)); 
}

/**
 * @brief Calculates a security-oriented score for a device.
 * @param dev Reference to the device profile to update.
 */
void updateThreatScore(BTDeviceInfo &dev) {
  dev.threatScore = 0; // Reset score for recalculation

  if (dev.name.length() == 0) dev.threatScore += 2; // Nameless device +2 (Anonymity)
  if (dev.mac.startsWith("00:00")) dev.threatScore +=3; // Suspicious MAC +3 (Non-standard/Falsified)
  if (dev.stability < 2) dev.threatScore += 1;  // Unstable signal +1 (Moving target/Interference)
  // Note: Original code had +4 here, adjusted to +3 for consistency with score tiers.
  if (dev.distance < 2.0) dev.threatScore += 3; // Very close +3 (High Proximity)
}

/**
 * @brief Manages the state of the device vector: UPDATE existing profiles or ADD new ones.
 * @param name The detected device name.
 * @param mac The detected MAC address.
 * @param rssi The current RSSI.
 */
void addOrUpdateDevice(String name, String mac, int rssi){
  float dist = estimateDistance(rssi);
  unsigned long now = millis();

  // 1. UPDATE: Check if the device exists and update its profile
  for (auto &d : devices) {
    if (d.mac == mac ){
      // Stability Logic: If RSSI change is < 4 dBm, signal is stable (increase stability).
      // Otherwise, the signal is fluctuating (decrease stability).
      d.stability = abs(d.rssi - rssi) < 4 ? d.stability + 1 : d.stability - 1;

      if (d.stability < 0) d.stability = 0; // Prevent stability from going negative
      
      // Update core metrics
      d.rssi = rssi;
      d.distance = dist;
      d.lastSeen = now;

      // Recalculate and update the score
      updateThreatScore(d);
      return; // Exit function immediately after updating (highly efficient)
    }
  }

  // 2. ADD: If the device was not found, add a new profile
  // FIFO memory guard: Remove the oldest profile if the vector is full
  if(devices.size() >= MAX_DEVICES) devices.erase(devices.begin()); 

  BTDeviceInfo dev;
  dev.name = name;
  dev.mac = mac;
  dev.rssi = rssi;
  dev.distance = dist;
  dev.lastSeen = now;
  dev.stability = 1; // Initial stability score

  updateThreatScore(dev);
  devices.push_back(dev);
}

/**
 * @brief Prints the full analytical profile of a single device to Serial.
 * @param d The device profile structure.
 */
void printDevice(const BTDeviceInfo &d){
  Serial.println("------------------YIPPEEEEEEEEEE---------------------");
  Serial.print("Name:                     ");
  // If name is empty, print (Hidden)
  Serial.println(d.name.length()? d.name : "(Hidden)"); 

  Serial.print("MAC:                      ");
  Serial.println(d.mac);

  Serial.print("Vendor:                   ");
  Serial.println(getVendorFromMAC(d.mac));

  Serial.print("RSSI:                     ");
  Serial.println(d.rssi);

  Serial.print("Distance ~:               ");
  Serial.print(d.distance, 2); // Print distance with 2 decimal places
  Serial.println(" m");

  Serial.print("Stability:                ");
  Serial.println(d.stability);

  Serial.print("Threat Score:             ");
  Serial.println(d.threatScore);

  Serial.print("Last Seen:                ");
  Serial.print(d.lastSeen / 1000);
  Serial.println(" sec");
}

/**
 * @brief Iterates through all stored device profiles and prints the summary.
 */
void printSummary(){
  Serial.println("\n================ DEVICE SUMMARY ==============");
  for (auto &d : devices)
    printDevice(d);

  Serial.println("\n======================END================");
}

/**
 * @brief Asynchronous Callback Function
 * This is executed by the ESP32 whenever a Bluetooth advertising packet is received.
 * @param dev Pointer to the detected device object.
 */
void cb (BTAdvertisedDevice *dev){
  String name = dev->getName().c_str();
  String mac = dev->getAddress().toString().c_str();
  int rssi = dev->getRSSI();

  // Send raw data to the state management engine
  addOrUpdateDevice(name, mac, rssi);

  // Immediate feedback on detection
  Serial.print("[+] Detected :");
  Serial.print(name);
  Serial.print(" | MAC: ");
  Serial.print(mac);
  Serial.print(" | RSSI ");
  Serial.println(rssi);
}

// ===============================
// ARDUINO CORE FUNCTIONS
// ===============================

void setup() {
  Serial.begin(115200);
  delay(500);

  Serial.println("====================================");
  Serial.println(" ESP32 Advanced Bluetooth Scanner by OCSALY.COM / TYPHONISK");
  Serial.println("Advanced Security Version (Passive Recon)");
  Serial.println("====================================");

  // Initialize Bluetooth Classic as the scanner/server
  if (!SerialBT.begin("ESP32Scanner", true)) {
    Serial.println("Bluetooth init failed. Check board settings.");
    return;
  }
  Serial.println("Scanner is ready.\n");
}

void loop() {
  Serial.println("\n[SCAN] Starting asynchronous discovery...");
  
  // Start the non-blocking scan, passing the callback function
  int16_t found = SerialBT.discoverAsync(cb);
  
  if (found < 0) {
    Serial.println("Scan Failed.");
  } else {
    Serial.printf("Scan cycle finished. %d device events processed.\n", found);
  }

  // Print the summary of all stored profiles
  printSummary();
  
  // Wait 4 seconds before the next major scan cycle
  delay(4000); 
}
