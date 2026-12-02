#include <Arduino.h>
#include <Wire.h>
#include <SPI.h>
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>
#include <MFRC522.h>
#include <Adafruit_SSD1306.h>
#include <Adafruit_ADXL345_U.h>
#include <Preferences.h>
#include <time.h>
#include "crypto.h"
#include "gesture.h"
#if __has_include("../include/autenticador_config.h")
#include "../include/autenticador_config.h"
#else
#include "autenticador_config.example.h"
#endif

#ifndef ADXL_Z_SIGN
#define ADXL_Z_SIGN 1
#endif
constexpr int LED_R=27, LED_G=32, LED_B=33, BUTTON=17;
constexpr int ROWS[]={13,14,25,26}, COLS[]={34,35,36};
constexpr char KEYS[4][3]={{'1','2','3'},{'4','5','6'},{'7','8','9'},{'*','0','#'}};
constexpr uint32_t ACK_TIMEOUT=10000, COOLDOWN=60;
Adafruit_SSD1306 display(128,64,&Wire,-1);
Adafruit_ADXL345_Unified accel(12345);
MFRC522 rfid(4,16);
WebSocketsClient ws;
Preferences limits;
GestureDetector gesture;
enum class State { OFFLINE, IDLE, REVIEW, CARD, PIN, GESTURE, ACK, RESULT, FATAL };
State state=State::OFFLINE;
bool oledOK=false, wsStarted=false, authenticated=false;
String requestId, nonce, pin, decision, account, service, notice;
String originIP, originLocation, action, newPolicy;
const char *stageNames[]={"cartao","pin","gesto"};
uint8_t plan[3]={0,1,2}, planSize=3;
double expires=0, created=0;
uint32_t deadline=0, ackSince=0, resultSince=0, lastScreen=0, lastSample=0;
uint8_t completed=0, gestureIndex=0, failures=0;
uint64_t blockedUntil=0;

void rgb(bool r,bool g,bool b) { digitalWrite(LED_R,r); digitalWrite(LED_G,g); digitalWrite(LED_B,b); }
bool active() { return state==State::REVIEW || state==State::CARD || state==State::PIN || state==State::GESTURE; }
void screen(const String &title,const String &body="") {
  if (!oledOK) return;
  display.clearDisplay(); display.setTextSize(1); display.setTextColor(SSD1306_WHITE);
  display.setCursor(0,0); display.println(title); display.println(); display.println(body); display.display();
}
void finish(const String &message,bool approved=false) {
  pin=""; state=State::RESULT; resultSince=millis(); rgb(!approved,approved,0);
  screen(message); Serial.println(message);
}
void fatal(const char *message) { state=State::FATAL; rgb(1,0,0); screen("Falha - bloqueado",message); Serial.println(message); }
bool sendJson(JsonDocument &doc) { String text; serializeJson(doc,text); return ws.sendTXT(text); }
void respond(const char *value) {
  decision=value;
  String stages;

  JsonDocument doc;
  doc["tipo"]="resposta"; doc["pedido_id"]=requestId; doc["decisao"]=decision;
  JsonArray array=doc["etapas"].to<JsonArray>();
  for (uint8_t i=0;i<completed;++i) { array.add(stageNames[plan[i]]); if (i) stages+=","; stages+=stageNames[plan[i]]; }
  String signature=signMessage(requestId+"|"+nonce+"|"+decision+"|"+stages);
  if (!signature.length()) { fatal("Falha de assinatura"); ws.disconnect(); return; }
  doc["assinatura"]=signature;
  state=State::ACK; ackSince=millis(); pin=""; rgb(0,0,1); screen("Aguardando servidor");
  if (!sendJson(doc)) { finish("Sem comunicacao"); ws.disconnect(); }
}
void beginStage() {
  pin=""; notice=""; gestureIndex=0; gesture.reset();
  if (completed>=planSize) { respond("aprovado"); return; }
  state=plan[completed]==0?State::CARD:plan[completed]==1?State::PIN:State::GESTURE;
  lastScreen=millis()-500;
}
void stagePassed() { ++completed; beginStage(); }

void failed(const char *stage) {
  ++failures;
  if (limits.putUChar("fails",failures)!=1) { fatal("Falha NVS"); ws.disconnect(); return; }
  // Registra cada falha sem transmitir PIN, UID ou movimento secreto.
  JsonDocument doc;
  doc["tipo"]="evento"; doc["pedido_id"]=requestId; doc["etapa"]=stage; doc["tentativa"]=failures;
  doc["assinatura"]=signMessage("event|"+requestId+"|"+nonce+"|"+stage+"|"+String(failures));
  if (!sendJson(doc)) { finish("Sem comunicacao"); ws.disconnect(); return; }
  pin=""; gestureIndex=0; gesture.reset();
  notice="Falha "+String(failures)+"/3";
  if (failures>=3) {
    blockedUntil=(uint64_t)time(nullptr)+COOLDOWN;
    if (limits.putULong64("until",blockedUntil)!=8) { fatal("Falha NVS"); ws.disconnect(); return; }
    respond("bloqueado");
  }
}

// GPIOs 34/35/36 sao somente entradas e precisam de pull-up EXTERNO 10k a 3,3 V.
// Uma linha ativa por vez; outras ficam em alta impedancia. Multiteclas sao rejeitadas.
char rawKey() {
  char key=0; int count=0;
  for (int row=0;row<4;++row) {
    digitalWrite(ROWS[row],LOW); pinMode(ROWS[row],OUTPUT); delayMicroseconds(50);
    for (int col=0;col<3;++col) if (digitalRead(COLS[col])==LOW) {key=KEYS[row][col]; ++count;}
    pinMode(ROWS[row],INPUT);
  }
  return count>1?'!':key;
}
char keyEvent() {
  static char previous=0, stable=0;
  static bool released=false;
  static uint32_t changed=0;
  char key=rawKey();
  if (key!=previous) {previous=key; changed=millis();}
  if (millis()-changed>=35 && key!=stable) {
    stable=key;
    if (!key) released=true;
    else { bool emit=released && key!='!'; released=false; if (emit) return key; }
  }
  // Inicialmente exige que todas as teclas estejam soltas.
  if (!key && millis()-changed>=35) released=true;
  return 0;
}
bool denyPressed() {
  static bool previous=false, stable=false;
  static uint32_t changed=0;
  bool down=digitalRead(BUTTON)==LOW;
  if (down!=previous) { previous=down; changed=millis(); }
  if (millis()-changed>=35) stable=down;
  return stable; // Botao mantido pressionado tambem nega um pedido novo.
}
bool i2cPresent(uint8_t addr) { Wire.beginTransmission(addr); return Wire.endTransmission()==0; }

void onSocket(WStype_t type,uint8_t *payload,size_t length) {
  if (type==WStype_CONNECTED) {
    Serial.println("[WSS] Canal TLS/WebSocket conectado. Aguardando desafio.");
    screen("WSS conectado","Autenticando terminal");
    return;
  }
  if (type==WStype_ERROR) {
    Serial.println("[WSS] Erro de transporte. Confira o erro TLS/rede acima.");
    return;
  }
  if (type==WStype_DISCONNECTED) {
    Serial.println("[WSS] Desconectado. Nova tentativa automatica em 5s.");
    authenticated=false;
    if (state==State::FATAL) return;
    if (active() || state==State::ACK) finish("Sem comunicacao");
    else if (state!=State::RESULT) {state=State::OFFLINE; rgb(1,0,0); screen("Servidor desconectado");}
    requestId=""; pin=""; return;
  }
  if (type!=WStype_TEXT || state==State::FATAL) return;
  JsonDocument doc;
  if (length>2048 || deserializeJson(doc,payload,length)) { ws.disconnect(); return; }
  String kind=doc["tipo"] | "";
  if (kind=="desafio") {
    Serial.println("[AUTH] Desafio recebido; enviando assinatura.");
    String challenge=doc["nonce"] | "";
    if (challenge.length()!=32) { ws.disconnect(); return; }
    JsonDocument hello; hello["tipo"]="hello";
    String sig=signMessage("terminal|"+challenge);
    if (!sig.length()) { fatal("Falha de assinatura"); ws.disconnect(); return; }
    hello["assinatura"]=sig;
    if (!sendJson(hello)) { Serial.println("[AUTH] Falha ao enviar assinatura."); ws.disconnect(); }
  } else if (kind=="autenticado") {
    Serial.println("[AUTH] Terminal autenticado pelo servidor.");
    authenticated=true;
    if (state!=State::RESULT) {state=State::IDLE; rgb(0,0,1); screen("Terminal conectado","Aguardando pedido");}
  } else if (kind=="pedido") {
    if (!authenticated || active() || state==State::ACK) { ws.disconnect(); return; }
    requestId=doc["pedido_id"] | ""; nonce=doc["nonce"] | "";
    account=doc["usuario"] | ""; service=doc["servico"] | "Laboratorio";
    created=doc["criado_em"] | 0.0; expires=doc["expira_em"] | 0.0;
    completed=0; pin=""; notice=""; gestureIndex=0; gesture.reset();
    originIP=doc["origem_ip"] | "desconhecido";
    originLocation=doc["localizacao"] | "Indisponivel";
    action=doc["acao"] | "";
    newPolicy="";
    JsonArray stages=doc["etapas"].as<JsonArray>();
    planSize=stages.size();
    bool validPlan=stages.size()>=1 && stages.size()<=3;
    int previous=-1;
    for (uint8_t i=0;validPlan && i<planSize;++i) {
      String name=stages[i] | ""; int id=-1;
      for (int j=0;j<3;++j) if (name==stageNames[j]) id=j;
      if (id<=previous) validPlan=false;
      else { plan[i]=id; previous=id; }
    }
    if (action=="config") {
      JsonArray selected=doc["etapas_novas"].as<JsonArray>();
      validPlan=validPlan && planSize==3 && selected.size()>=1 && selected.size()<=3;
      int prior=-1;
      for (JsonVariant value:selected) {
        String name=value | ""; int id=-1;
        for (int j=0;j<3;++j) if (name==stageNames[j]) id=j;
        if (id<=prior) validPlan=false;
        else { prior=id; newPolicy+=id==0?"C ":id==1?"P ":"G "; }
      }
    }
    double remaining=expires-(double)time(nullptr);
    if (requestId.length()!=32 || nonce.length()!=32 || remaining<=0 || remaining>125) {
      finish("Pedido invalido"); ws.disconnect(); return;
    }
    deadline=millis()+(uint32_t)(remaining*1000);
    state=State::CARD;
    // As tres credenciais locais pertencem exclusivamente a ACCOUNT.
    if (account!=ACCOUNT || (action!="login" && action!="config") || !validPlan) {
      respond("negado"); return;
    }
    if (failures>=3 && !blockedUntil) { blockedUntil=(uint64_t)time(nullptr)+COOLDOWN; limits.putULong64("until",blockedUntil); }
    if (blockedUntil && (uint64_t)time(nullptr)<blockedUntil) {respond("bloqueado"); return;}
    if (blockedUntil) {failures=0; blockedUntil=0; limits.putUChar("fails",0); limits.putULong64("until",0);}
    state=State::REVIEW; rgb(1,1,0); lastScreen=millis()-500;
  } else if (kind=="resultado" && state==State::ACK && String(doc["pedido_id"] | "")==requestId) {
    bool ok=doc["ok"] | false;
    if (ok && decision=="aprovado") {
      failures=0; blockedUntil=0; limits.putUChar("fails",0); limits.putULong64("until",0);
      finish(action=="config"?"Etapas atualizadas":"Acesso autorizado",true);
    } else finish(ok ? (decision=="bloqueado" ? "Bloqueado por 60s" : "Acesso negado") : "Servidor recusou");
    requestId="";
  } else if (kind=="expirado" && String(doc["pedido_id"] | "")==requestId && (active() || state==State::ACK)) {
    finish("Pedido expirado"); requestId="";
  }
}

void setup() {
  Serial.begin(115200);
  Serial.println("\nAutenticador IoT - diagnostico de conexao habilitado");
  for (int p:{LED_R,LED_G,LED_B}) pinMode(p,OUTPUT);
  rgb(0,0,0); pinMode(BUTTON,INPUT_PULLUP);
  for (int p:ROWS) pinMode(p,INPUT);
  for (int p:COLS) pinMode(p,INPUT);
  Wire.begin(21,22); Wire.setTimeOut(50);
  oledOK=i2cPresent(0x3C) && display.begin(SSD1306_SWITCHCAPVCC,0x3C,true,false);
  if (!oledOK) { fatal("OLED ausente"); return; }
  screen("Inicializando");
  pinMode(4,OUTPUT); digitalWrite(4,HIGH); pinMode(16,OUTPUT);
  SPI.begin(18,19,23,4); digitalWrite(16,LOW); delay(100); digitalWrite(16,HIGH); delay(100);
  rfid.PCD_Init(); delay(100);
  byte version=rfid.PCD_ReadRegister(MFRC522::VersionReg);
  if (version==0 || version==255 || (rfid.PCD_ReadRegister(MFRC522::TxControlReg)&3)!=3) {fatal("Falha RC522"); return;}
  if (!i2cPresent(0x53) || !accel.begin(0x53)) {fatal("Falha ADXL345"); return;}
  accel.setRange(ADXL345_RANGE_2_G); accel.setDataRate(ADXL345_DATARATE_50_HZ);
  if (!initIdentity() || !limits.begin("limits",false)) {fatal("Falha identidade/NVS"); return;}
  failures=limits.getUChar("fails",0); blockedUntil=limits.getULong64("until",0);
  if (String(WIFI_SSID)=="PREENCHER" || !String(SERVER_CA).startsWith("-----BEGIN CERTIFICATE-----") ||
      strlen(PIN_HASH)!=64 || !strlen(GESTURES) || strspn(GESTURES,"LFRB")!=strlen(GESTURES) ||
      strlen(GESTURES)>12 || String(CARD_UID)=="PREENCHER") {fatal("Configure autenticador_config.h"); return;}
  WiFi.mode(WIFI_STA); WiFi.setAutoReconnect(true); WiFi.begin(WIFI_SSID,WIFI_PASSWORD);
  Serial.printf("[REDE] Destino: wss://%s:%u/ws/terminal\n",SERVER_HOST,SERVER_PORT);
  // TLS valida o certificado e o nome/IP. Nao utiliza setInsecure().
  configTime(0,0,"pool.ntp.org","time.google.com");
  screen("Conectando Wi-Fi","Aguardando horario");
  ws.onEvent(onSocket); ws.setReconnectInterval(5000); ws.enableHeartbeat(15000,3000,2);
}

void loop() {
  if (state==State::FATAL) {delay(10); return;}
  static int previousWiFi=-1;
  static uint32_t nextClockMessage=0;
  int wifiState=WiFi.status();
  if (wifiState!=previousWiFi) {
    previousWiFi=wifiState;
    Serial.printf("[WIFI] Estado=%d (3=conectado)\n",wifiState);
    if (wifiState==WL_CONNECTED) {
      Serial.printf("[WIFI] IP=%s gateway=%s sinal=%d dBm\n",
                    WiFi.localIP().toString().c_str(),WiFi.gatewayIP().toString().c_str(),WiFi.RSSI());
      if (!wsStarted) screen("WiFi conectado","Sincronizando horario");
    }
  }
  if (!wsStarted && wifiState==WL_CONNECTED && time(nullptr)<=1735689600 &&
      (int32_t)(millis()-nextClockMessage)>=0) {
    nextClockMessage=millis()+10000;
    Serial.println("[NTP] Aguardando hora valida; confira acesso a internet/NTP.");
  }
  if (!wsStarted && WiFi.status()==WL_CONNECTED && time(nullptr)>1735689600) {
    time_t now=time(nullptr); struct tm utc; gmtime_r(&now,&utc);
    char timestamp[32]; strftime(timestamp,sizeof(timestamp),"%Y-%m-%d %H:%M:%S UTC",&utc);
    Serial.printf("[NTP] %s. Iniciando WSS com verificacao do certificado.\n",timestamp);
    ws.beginSslWithCA(SERVER_HOST,SERVER_PORT,"/ws/terminal",SERVER_CA,""); wsStarted=true;
  }
  if (wsStarted) ws.loop();
  // Diagnostico local sob comando USB: envie d para ativar/desativar.
  static bool accelDiagnostic=false;
  static uint32_t lastDiagnostic=0;
  while (Serial.available()) {
    char command=Serial.read();
    if (command=='d') { accelDiagnostic=!accelDiagnostic; Serial.println(accelDiagnostic?"[ADXL] Diagnostico ON":"[ADXL] Diagnostico OFF"); }
  }
  if (accelDiagnostic && millis()-lastDiagnostic>=300) {
    lastDiagnostic=millis();
    if (!i2cPresent(0x53)) Serial.println("[ADXL] Sensor sem resposta I2C");
    else {
      sensors_event_t sample; accel.getEvent(&sample);
      float ax=sample.acceleration.x, ay=sample.acceleration.y, az=sample.acceleration.z;
      Serial.printf("[ADXL] x=%.2f y=%.2f z=%.2f norm=%.2f roll=%.1f pitch=%.1f\n",
        ax,ay,az,sqrtf(ax*ax+ay*ay+az*az),atan2f(ax,az)*57.29578f,atan2f(ay,az)*57.29578f);
    }
  }
  char key=keyEvent(); bool deny=denyPressed();
  if (active() && (time(nullptr)>=expires || (int32_t)(millis()-deadline)>=0)) {finish("Pedido expirado"); requestId="";}
  if (active() && deny) respond("negado");
  if (state==State::REVIEW && key=='#') beginStage();
  else if (state==State::CARD && rfid.PICC_IsNewCardPresent() && rfid.PICC_ReadCardSerial()) {
    String uid; for (byte i=0;i<rfid.uid.size;++i) {if (rfid.uid.uidByte[i]<16) uid+='0'; uid+=String(rfid.uid.uidByte[i],HEX);}
    uid.toUpperCase(); rfid.PICC_HaltA(); rfid.PCD_StopCrypto1();
    if (constantEqual(uid,CARD_UID)) {stagePassed();}
    else failed("cartao");
  } else if (state==State::PIN && key) {
    if (key=='*') {if (pin.length()) pin.remove(pin.length()-1);}
    else if (key=='#') {
      if (constantEqual(sha256Hex(String(PIN_SALT)+":"+pin),PIN_HASH)) {
        stagePassed();
      } else failed("pin");
    } else if (key>='0' && key<='9' && pin.length()<12) pin+=key;
  } else if (state==State::GESTURE && millis()-lastSample>=20) {
    lastSample=millis();
    if (!i2cPresent(0x53)) {finish("Falha no sensor"); ws.disconnect(); return;}
    sensors_event_t e; accel.getEvent(&e);
    float x=SWAP_XY?e.acceleration.y:e.acceleration.x, y=SWAP_XY?e.acceleration.x:e.acceleration.y;
    char move=gesture.update(SIGN_X*x,SIGN_Y*y,ADXL_Z_SIGN*e.acceleration.z,millis(),ZERO_ROLL,ZERO_PITCH);
    if (move) {
      if (move!=GESTURES[gestureIndex]) failed("gesto");
      else if (++gestureIndex==strlen(GESTURES)) {stagePassed();}
    }
  }
  if (state==State::ACK && millis()-ackSince>ACK_TIMEOUT) {finish("Sem confirmacao"); ws.disconnect();}
  if (state==State::RESULT && millis()-resultSince>4000) {
    state=authenticated?State::IDLE:State::OFFLINE; rgb(!authenticated,0,authenticated);
    screen(authenticated?"Aguardando pedido":"Sem conexao");
  }
  if (active() && millis()-lastScreen>=250) {
    lastScreen=millis(); time_t when=(time_t)created; struct tm tm; localtime_r(&when,&tm);
    char stamp[16]; strftime(stamp,sizeof(stamp),"%H:%M:%S UTC",&tm);
    if (state==State::REVIEW) {
      String body=account.substring(0,21)+"\nIP "+originIP.substring(0,18)+"\n"+originLocation.substring(0,21)+"\n";
      if (action=="config") body+="Novas: "+newPolicy+"\nC:cartao P:PIN G:gesto\n";
      else body+=String(stamp)+"\n";
      body+="# inicia / botao nega";
      screen(action=="config"?"ALTERAR ETAPAS":"PEDIDO DE LOGIN",body);
      delay(2); return;
    }
    String title=String(completed+1)+"/"+String(planSize)+" "+(state==State::CARD?"Aproxime cartao":state==State::PIN?"PIN (# confirma)":"Faca a sequencia");
    String detail=service.substring(0,21)+"\n"+account.substring(0,21)+"\n"+stamp+"\n";
    if (state==State::PIN) {for (size_t i=0;i<pin.length();++i) detail+='*'; detail+="  * apaga";}
    else if (state==State::GESTURE) detail+="Passos "+String(gestureIndex)+"/"+String(strlen(GESTURES))+"; neutro";
    detail+="\n"+String((int)(expires-time(nullptr)))+"s "+notice;
    screen(title,detail);
  }
  delay(2);
}
