#pragma once
/*
 * I18n — the UI texts (English only). All texts are in i18n_strings.h, so they stay in one place.
 * Usage: T(MENU_STATUS) -> "Status".
 * Each text is a constexpr char array. It stays in flash and has no pointer table.
 */
#include <Arduino.h>

namespace I18n {
#define X(id, text) inline constexpr char id[] = text;
#include "i18n_strings.h"
#undef X
}  // namespace I18n

// Short form for the pages: T(MENU_STATUS)
#define T(id) I18n::id
