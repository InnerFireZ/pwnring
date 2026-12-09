/* ONLY this integer-boundary bridge uses-fshort-enums to match genuine adc.a. */
#include <stdint.h>
#include "adc_lib.h"
_Static_assert(sizeof(ADC_ErrorStatus)==1,"adc.a small-enum error-pointer ABI required");
_Static_assert(sizeof(ADC_SampleMode)==1,"adc.a small-enum mode ABI required");
enum { FACTORY=1, ORIGINAL_FALLBACK=2 };
static uint8_t selected_mode;
int pwn_owned_adc_calibration_init(void){
 /* Result2 explicitly means factory calibration was ABSENT, not SDK success. */
 selected_mode=ADC_CalibrationInit()?FACTORY:ORIGINAL_FALLBACK;return selected_mode;
}
unsigned pwn_owned_adc_mode(void){return selected_mode;}
int pwn_owned_adc_voltage_mv(uint16_t raw,uint32_t *battery_mv){
 if(!selected_mode||raw>4095||!battery_mv||((uintptr_t)battery_mv&3u))return 0;
 float voltage;
 if(selected_mode==FACTORY){
  ADC_ErrorStatus error=NO_ERROR;
  voltage=ADC_GetVoltage(BYPASS_SINGLE_MODE,(int32_t)raw,&error);
  if(error!=NO_ERROR||!(voltage>=0.0f&&voltage<=900.0f))return 0;
 }else{
  /* Root's pure-FLASH proof: binary64 multiply, SUBTRACT, d2uiz, low16.
   * The raw bound makes the positive result<1000; negative conversion is0. */
  double nominal=(double)raw*0.2511;
  nominal=nominal-32.7247;
  uint32_t whole=nominal>0.0?(uint32_t)nominal:0;
  voltage=(float)(uint16_t)whole;
 }
 /* Exact binary32 scale409b406a in the original sampler. */
 *battery_mv=(uint32_t)(voltage*0x1.3680d4p+2f);return 1;
}
