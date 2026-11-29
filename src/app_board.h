#pragma once
/*
 * Board — on-board hardware of the Waveshare ESP32-S3-Zero:
 *   - RGB status LED (WS2812 on GPIO21)
 *   - BOOT button (GPIO0): hold 5 s while running -> reset passwords only
 *
 * LED colours: orange — starting, blue — no router, yellow — router but no internet,
 *              green — all good, purple — OTA update, blinking red — password reset.
 * Only Board::loop() writes the LED. Other code sets an activity; the LED shows it.
 */
#include <Arduino.h>

namespace Board {

void begin();
void loop();                                   // LED status + BOOT button

enum Activity : uint8_t { IDLE, UPDATE };      // UPDATE (purple) has priority over the status colour
void setActivity(Activity a);                  // safe from any task

}  // namespace Board
