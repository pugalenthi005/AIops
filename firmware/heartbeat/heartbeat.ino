#include <OneWire.h>
#include <DallasTemperature.h>

// Data wire connected to GPIO 4 (often labeled D4 on classic ESP32 DevKit boards)
#define ONE_WIRE_BUS 4

// Set up a OneWire instance to communicate with any OneWire devices
OneWire oneWire(ONE_WIRE_BUS);

// Pass the OneWire reference to the DallasTemperature library
DallasTemperature sensors(&oneWire);

void setup() {
  Serial.begin(115200);
  delay(100); // Brief pause so Serial Monitor catches startup text
  Serial.println("ESP32 DS18B20 Temperature Sensor Ready");

  // Initialize the sensor(s)
  sensors.begin();
  Serial.print("Sensors found: ");
  Serial.println(sensors.getDeviceCount());
}

void loop() {
  // Send command to all sensors on the bus to measure temperature
  sensors.requestTemperatures();

  // Read temperature in Celsius from the first sensor (index 0)
  float tempC = sensors.getTempCByIndex(0);

  // Check that the sensor is connected and responding
  if (tempC != DEVICE_DISCONNECTED_C) {
    float tempF = (tempC * 9.0 / 5.0) + 32.0;

    Serial.print("Temperature: ");
    Serial.print(tempC, 2);
    Serial.print(" C  |  ");
    Serial.print(tempF, 2);
    Serial.println(" F");
  } else {
    Serial.println("Error: Sensor not found. Check wiring, GPIO 4, and 4.7k pull-up to 3V3.");
  }

  delay(1000); // Read every 1 second
}