#pragma once
#include <Arduino.h>
bool initIdentity();
String signMessage(const String &message);
String sha256Hex(const String &message);
bool constantEqual(const String &a, const String &b);
