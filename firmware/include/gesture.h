#pragma once
#include <cmath>
#include <cstdint>

// Sem dependencias Arduino: o mesmo classificador pode ser testado no computador.
class GestureDetector {
  float x=0, y=0, z=0;
  bool initialized=false, armed=false;
  char candidate=0;
  uint32_t since=0;
public:
  void reset() { initialized=false; armed=false; candidate=0; since=0; }
  char update(float ax, float ay, float az, uint32_t now, float zeroRoll=0, float zeroPitch=0) {
    if (!std::isfinite(ax) || !std::isfinite(ay) || !std::isfinite(az)) { reset(); return 0; }
    float norm=std::sqrt(ax*ax+ay*ay+az*az);
    // Rejeita sacudidas, queda livre, sensor invertido e amostras sem gravidade.
    if (norm<7.0f || norm>12.5f || az<3.0f) { reset(); return 0; }
    if (!initialized) { x=ax; y=ay; z=az; initialized=true; }
    x += 0.2f*(ax-x); y += 0.2f*(ay-y); z += 0.2f*(az-z);
    float roll=std::atan2(x,z)*57.29578f-zeroRoll;
    float pitch=std::atan2(y,z)*57.29578f-zeroPitch;
    char next=0;
    if (std::fabs(roll)<12 && std::fabs(pitch)<12) next='N';
    else if (std::fabs(roll)>=28 && std::fabs(pitch)<18) next=roll<0?'L':'R';
    else if (std::fabs(pitch)>=28 && std::fabs(roll)<18) next=pitch<0?'F':'B';
    if (next != candidate) { candidate=next; since=now; }
    if (next=='N' && now-since>=250) armed=true;
    if (next && next!='N' && armed && now-since>=300) {
      armed=false;
      return next;
    }
    return 0;
  }
};
