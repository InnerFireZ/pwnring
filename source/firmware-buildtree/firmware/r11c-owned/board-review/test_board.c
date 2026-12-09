/* Test-only anonymous register model. Never linked into firmware. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include "rtl876x_uart.h"
#include "trace.h"
static void model_log(const char *,...) __attribute__((unused));
static uint8_t model_rx_len(UART_TypeDef *) __attribute__((unused));
static uint8_t model_rx_byte(UART_TypeDef *) __attribute__((unused));
static void model_rx_clear(UART_TypeDef *) __attribute__((unused));
#undef DBG_DIRECT
#define DBG_DIRECT(...) model_log(__VA_ARGS__)
#define UART_GetRxFIFODataLen(p) model_rx_len(p)
#define UART_ReceiveByte(p) model_rx_byte(p)
#define UART_ClearRxFIFO(p) model_rx_clear(p)
#include <sys/mman.h>
#include "rtl876x_nvic.h"
static void model_owned_pending_clear(IRQn_Type irq);
#define NVIC_ClearPendingIRQ(irq) model_owned_pending_clear(irq)
#include "../board.c"
#include "../owned_charger_policy.c"
static uint8_t rx_bytes[128];static unsigned rx_count,rx_at,rx_reads,rx_clears,rx_forced_len,rx_error,log_count,geometry_calls;static char logs[32][160];static int clock_race,clock_lock_race,pending_epoch_lock;static unsigned lsr_reads,inject_lsr_at,inject_lsr_error;
static unsigned checks,events,notifies,wire_count,pad_calls,clock_calls,irq_calls,owned_irq_disabled,owned_pending_clears;static uint32_t disabled_bits,cleared_bits;
static uint8_t wire[1024],reply[16];
static uint32_t now,epoch=7;
static uint32_t adc_mv=3800;static int adc_ok=1,adc_done=1,calibration_ok=1,i2c_ok=1,write_ok=1;
static uint8_t pmic_id=0xe5,pmic_status=2,pmic_reg2=0x21;static unsigned pmic_writes,adc_starts,adc_reads,transaction_count;static uint8_t transactions[512];static uint8_t pmic_regs[16];
struct bus_event {uint8_t reg,value,write;};static struct bus_event bus_trace[512];static unsigned bus_events,bus_attempts,fail_transaction,advance_after_write;
static void edge(int high,uint32_t ms);
static int inject_down;
static int source_peer=1;static unsigned current_conn=2;
uint32_t I2C_TimeOut;static int context=1,clock_ok=1,time_ok=1,percent=83,charging=1,fifo=1,mask,accepted=1,updating;
static uint32_t event_started,event_epoch;static int event_hold;
#define CHECK(x) do{checks++;assert(x);}while(0)
static void task(void){assert(!mask);}
static void model_log(const char *fmt,...){assert(!mask);assert(log_count<32);va_list ap;va_start(ap,fmt);vsnprintf(logs[log_count++],160,fmt,ap);va_end(ap);}
static uint8_t model_rx_len(UART_TypeDef *p){assert(p==UART0&&!mask);return rx_forced_len?rx_forced_len:(uint8_t)(rx_count-rx_at);}
static uint8_t model_rx_byte(UART_TypeDef *p){assert(p==UART0&&!mask&&rx_at<rx_count);rx_reads++;return rx_bytes[rx_at++];}
static void model_rx_clear(UART_TypeDef *p){assert(p==UART0&&!mask);rx_at=rx_count=rx_forced_len=rx_error=0;rx_clears++;}
uint32_t pwn_bench_test_lsr_read(void){assert(!mask);lsr_reads++;if(inject_lsr_at==lsr_reads)rx_error=inject_lsr_error;uint32_t status=(fifo?UART_FLAG_TX_FIFO_EMPTY:0)|rx_error;rx_error=0;return status;}
#if PWNRING_BENCH_UART_INPUT
uint32_t flash_get_bank_addr(T_FLASH_LAYOUT_NAME name){assert(name==FLASH_FTL&&!mask);geometry_calls++;return 0x86a000;}
uint32_t flash_get_bank_size(T_FLASH_LAYOUT_NAME name){assert(name==FLASH_FTL&&!mask);geometry_calls++;return 0x6000;}
#endif

int pwn_owned_app_context(void){task();return context;}
int pwn_owned_update_busy(void){return updating;}
uint32_t runtime_irq_lock(void){uint32_t old=mask;mask=1;if(pending_epoch_lock){pending_epoch_lock=0;epoch++;}return old;}
void runtime_irq_unlock(uint32_t old){assert(mask);mask=old;}
uint32_t runtime_current_epoch(void){return epoch;}
unsigned runtime_connection(void){task();return current_conn;}
unsigned runtime_link(void){task();return 2;}
void runtime_notify(const uint8_t *p){task();memcpy(reply,p,16);notifies++;}
int pwn_owned_edge_clock_ms(uint32_t *ms){assert(!mask);*ms=now;if(clock_race){clock_race=0;epoch++;}if(clock_lock_race){clock_lock_race=0;pending_epoch_lock=1;}return clock_ok;}

int pwn_owned_wall_clock(char *s){task();memcpy(s,"12 34",5);return time_ok;}
int qring_button_produce(int hold,unsigned cause,short a,short b,uint32_t e,uint32_t start){task();assert(!a&&!b&&cause==(hold?0x12:0x11));events++;event_hold=hold;event_epoch=e;event_started=start;return accepted;}
void Pad_Config(uint8_t pin,PAD_Mode mode,PAD_PWR_Mode power,PAD_Pull_Mode pull,PAD_OUTPUT_ENABLE_Mode en,PAD_OUTPUT_VAL value){assert(mode==PAD_PINMUX_MODE&&power==PAD_IS_PWRON&&en==PAD_OUT_DISABLE&&(value==PAD_OUT_LOW||value==PAD_OUT_HIGH));assert((pin==8&&pull==PAD_PULL_NONE)||(pin==UART_RX_PIN&&pull==PAD_PULL_UP)||(pin==9&&pull==PAD_PULL_DOWN)||(pin==23&&pull==PAD_PULL_NONE)||((pin==20||pin==21)&&pull==PAD_PULL_UP));pad_calls++;}
void Pinmux_Config(uint8_t pin,uint8_t function){assert((pin==8&&function==UART0_TX)||(pin==UART_RX_PIN&&function==UART0_RX)||(pin==9&&function==DWGPIO)||(pin==23&&function==IDLE_MODE)||(pin==20&&function==I2C0_CLK)||(pin==21&&function==I2C0_DAT));}
void RCC_PeriphClockCmd(uint32_t p,uint32_t c,FunctionalState on){assert(on==ENABLE&&((p==0x08000001&&c==0x40000001)||(p==0x0c000100&&c==0x21000000)||(p==0x0c000001&&c==0x61000000)||(p==0x08010000&&c==0x60000001)));clock_calls++;}
void UART_StructInit(UART_InitTypeDef *u){memset(u,0,sizeof(*u));u->UART_TxDmaEn=u->UART_RxDmaEn=1;}
void UART_Init(UART_TypeDef *p,UART_InitTypeDef *u){assert(p==UART0&&u->UART_Div==(PWNRING_BENCH_UART_INPUT?2:271)&&u->UART_Ovsr==(PWNRING_BENCH_UART_INPUT?5:10)&&u->UART_OvsrAdj==(PWNRING_BENCH_UART_INPUT?0:586)&&u->UART_DmaEn==8&&!u->UART_TxDmaEn&&!u->UART_RxDmaEn);}
void UART_INTConfig(UART_TypeDef *p,uint32_t bits,FunctionalState en){assert(p==UART0&&bits==128&&en==DISABLE);}
FlagStatus UART_GetFlagStatus(UART_TypeDef *p,uint32_t flag){task();assert(p==UART0);return (pwn_bench_test_lsr_read()&flag)?SET:RESET;}
void UART_SendData(UART_TypeDef *p,const uint8_t *b,uint16_t n){task();assert(p==UART0&&n&&n<=16&&wire_count+n<sizeof(wire));memcpy(wire+wire_count,b,n);wire_count+=n;}
uint32_t GPIO_GetPin(uint8_t pin){assert(pin==9);return 512;}
void GPIO_StructInit(GPIO_InitTypeDef *g){memset(g,0,sizeof(*g));}
void GPIO_Init(GPIO_InitTypeDef *g){assert(g->GPIO_Pin==512&&g->GPIO_Mode==GPIO_Mode_IN&&g->GPIO_ITCmd==ENABLE&&g->GPIO_ITTrigger==GPIO_INT_Trigger_EDGE&&g->GPIO_ITPolarity==GPIO_INT_POLARITY_ACTIVE_HIGH&&g->GPIO_ITDebounce==GPIO_INT_DEBOUNCE_DISABLE&&g->GPIO_ControlMode==GPIO_SOFTWARE_MODE&&g->GPIO_DebounceTime==1);}
void GPIO_ClearINTPendingBit(uint32_t bits){assert(bits==512);}
void GPIO_MaskINTConfig(uint32_t bits,FunctionalState en){assert(bits==512&&en==DISABLE);}
void GPIO_INTConfig(uint32_t bits,FunctionalState en){assert(bits==512&&en==ENABLE);}
void NVIC_Init(NVIC_InitTypeDef *n){if(n->NVIC_IRQChannel==ADC_IRQn||n->NVIC_IRQChannel==UART0_IRQn||n->NVIC_IRQChannel==I2C0_IRQn){assert(n->NVIC_IRQChannelCmd==DISABLE);owned_irq_disabled++;disabled_bits|=1u<<n->NVIC_IRQChannel;}else assert(n->NVIC_IRQChannel==29&&n->NVIC_IRQChannelPriority==3&&n->NVIC_IRQChannelCmd==ENABLE);irq_calls++;}
static void model_owned_pending_clear(IRQn_Type irq){assert(irq==ADC_IRQn||irq==UART0_IRQn||irq==I2C0_IRQn);assert(disabled_bits&(1u<<irq));owned_pending_clears++;cleared_bits|=1u<<irq;}

uint32_t runtime_ticks(void){task();return now;}
int pwn_owned_link_snapshot(unsigned conn,struct pwn_owned_link *out){task();if(conn!=2)return 0;out->epoch=epoch;out->conn=2;for(unsigned i=0;i<7;i++)out->peer[i]=(uint8_t)(i+source_peer);return 1;}
int pwn_owned_adc_calibration_init(void){task();return calibration_ok;}
int pwn_owned_adc_voltage_mv(uint16_t raw,uint32_t *out){task();assert(raw==123);if(!adc_ok)return 0;*out=adc_mv;return 1;}
void ADC_DeInit(ADC_TypeDef *a){assert(a==ADC);}
void ADC_StructInit(ADC_InitTypeDef *a){memset(a,0,sizeof(*a));}
void ADC_Init(ADC_TypeDef *a,ADC_InitTypeDef *c){assert(a==ADC&&c->ADC_SampleTime==14&&c->ADC_Bitmap==0xffff);for(unsigned i=0;i<16;i++)assert(c->ADC_SchIndex[i]==3);}
void ADC_INTConfig(ADC_TypeDef *a,uint32_t flags,FunctionalState enable){assert(a==ADC&&flags==16&&enable==ENABLE);}
void ADC_BypassCmd(uint8_t channel,FunctionalState enable){task();assert(channel==3&&enable==ENABLE);}
void ADC_ClearINTPendingBit(ADC_TypeDef *a,uint32_t flags){task();assert(a==ADC&&flags==16);}
void ADC_Cmd(ADC_TypeDef *a,uint8_t mode,FunctionalState enable){task();assert(a==ADC&&mode==2);if(enable)adc_starts++;}
ITStatus ADC_GetINTStatus(ADC_TypeDef *a,uint32_t flag){task();assert(a==ADC&&flag==16);return adc_done?SET:RESET;}
uint16_t ADC_ReadRawData(ADC_TypeDef *a,uint8_t index){task();assert(a==ADC&&index==0);adc_reads++;return 123;}
void Pad_PullConfigValue(uint8_t pin,uint8_t value){assert((pin==20||pin==21)&&value==PAD_STRONG_PULL);}
void RCC_I2CClkDivConfig(I2C_TypeDef *i,uint16_t div){assert(i==I2C0&&div==I2C_CLOCK_DIV_1);}
void I2C_Cmd(I2C_TypeDef *i,FunctionalState enable){assert(i==I2C0);(void)enable;}
void I2C_StructInit(I2C_InitTypeDef *i){memset(i,0,sizeof(*i));}
void I2C_Init(I2C_TypeDef *i,I2C_InitTypeDef *c){assert(i==I2C0&&c->I2C_Clock==40000000&&c->I2C_ClockSpeed==300000&&c->I2C_DeviveMode==0x41&&c->I2C_AddressMode==0&&c->I2C_Ack==1);}
I2C_Status I2C_RepeatRead(I2C_TypeDef *i,uint8_t *reg,uint16_t wn,uint8_t *out,uint16_t rn){task();assert(i==I2C0&&wn==1&&rn==1&&I2C0->IC_TAR==7&&I2C_TimeOut==4096);if(inject_down){inject_down=0;edge(1,100);}
 bus_attempts++;if(!i2c_ok||bus_attempts==fail_transaction){*out=0x11;return I2C_ERR_TIMEOUT;}assert(transaction_count<512&&*reg<16);transactions[transaction_count++]=*reg;switch(*reg){case 10:*out=pmic_id;break;case 8:*out=pmic_status;break;default:*out=pmic_regs[*reg];break;}assert(bus_events<512);bus_trace[bus_events++]=(struct bus_event){*reg,*out,0};return I2C_Success;}
I2C_Status I2C_MasterWrite(I2C_TypeDef *i,uint8_t *data,uint16_t n){task();assert(i==I2C0&&I2C0->IC_TAR==7&&n==2&&data[0]<16);bus_attempts++;if(!i2c_ok||bus_attempts==fail_transaction)return I2C_ERR_TIMEOUT;assert(transaction_count<512&&bus_events<512);transactions[transaction_count++]=(uint8_t)(0x80|data[0]);bus_trace[bus_events++]=(struct bus_event){data[0],data[1],1};pmic_writes++;if(write_ok){pmic_regs[data[0]]=data[1];if(data[0]==10)pmic_id=data[1];}if(advance_after_write){now+=advance_after_write;advance_after_write=0;}return write_ok?I2C_Success:I2C_ERR_TIMEOUT;}
static void poll(uint32_t ms){now=ms;pwn_owned_board_poll(ms);}
static void edge(int high,uint32_t ms){*(volatile uint32_t *)&GPIO->INTSTATUS=512;*(volatile uint32_t *)&GPIO->DATAIN=high?512:0;now=ms;GPIO9_Handler();}
static void reset(void){
#if PWNRING_BENCH_UART_INPUT
 bench_synced=bench_down=bench_used=bench_flush=bench_pending_reject=bench_have_epoch=0;bench_epoch=bench_line_at=bench_down_at=bench_rx_errors=0;
#endif
 rx_at=rx_count=rx_reads=rx_clears=rx_forced_len=rx_error=log_count=geometry_calls=0;clock_race=clock_lock_race=pending_epoch_lock=0;lsr_reads=inject_lsr_at=inject_lsr_error=0;now=0;battery_pending=0;adc_checked=adc_mode=pmic_initialized=pmic_valid=battery_valid=1;adc_waiting=adc_samples=adc_restart=0;adc_next=1000000;battery_at=charger_at=0;battery_percent=(uint8_t)percent;charger_present=(uint8_t)charging;adc_ok=adc_done=calibration_ok=i2c_ok=write_ok=1;pmic_write_attempted=charger_write_uncertain=0;current_conn=2;pmic_id=0xe5;pmic_status=2;pmic_reg2=0x21;pmic_writes=adc_starts=adc_reads=transaction_count=0;source_peer=1;inject_down=0;failed=configured=charger_failed=0;charger_power_known=1;charger_next=1000000;bus_events=bus_attempts=fail_transaction=advance_after_write=0;memset(pmic_regs,0,sizeof(pmic_regs));pmic_regs[2]=pmic_reg2;*(volatile uint32_t*)&I2C0->IC_STATUS=I2C_FLAG_TFE;display_head=display_count=display_offset=0;edge_head=edge_count=input_overflow=last_level=button_down=hold_sent=input_quarantine=0;updating=0;wire_count=events=0;clock_ok=accepted=1;epoch=7;pwn_owned_board_faults=0;*(volatile uint32_t *)&GPIO->DATAIN=0;}
static void start_real_provider(void){reset();adc_checked=adc_mode=pmic_initialized=pmic_valid=battery_valid=0;adc_waiting=adc_samples=0;adc_next=0;charger_power_known=0;charger_next=0;}
static void collect(void){for(unsigned i=0;i<25;i++)poll(i*20);}
static int baseline_board_tests(void){
 void *memory=mmap((void*)0x40000000,0x30000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);assert(memory==(void*)0x40000000);
 pwn_owned_board_init();pwn_owned_board_init();CHECK(pad_calls==6&&clock_calls==4&&irq_calls==4&&owned_irq_disabled==3&&owned_pending_clears==6&&cleared_bits==disabled_bits&&disabled_bits==((1u<<ADC_IRQn)|(1u<<UART0_IRQn)|(1u<<I2C0_IRQn)));CHECK(runtime_brightness_on()==3&&runtime_brightness_off()==21);
 uint8_t frame[16]={3,2,1,2,3,4,5,0x32,3,21};
 for(unsigned color=0;color<3;color++){reset();frame[1]=(uint8_t)color;runtime_display(frame,16);frame[2]=99;fifo=0;poll(0);CHECK(!wire_count);fifo=1;poll(0);CHECK(wire_count==16);poll(0);CHECK(wire_count==18&&wire[0]==0x55&&wire[1]==0xaa&&wire[3]==color&&wire[4]==1);frame[2]=1;}
 reset();for(int i=0;i<5;i++)runtime_display(frame,16);CHECK(display_count==4&&(pwn_owned_board_faults&PWN_BOARD_DISPLAY_FULL));
 reset();context=0;runtime_display(frame,16);poll(0);CHECK(!display_count&&!wire_count);context=1;runtime_display(NULL,16);runtime_display(frame,15);CHECK(!display_count);
 reset();edge(1,100);edge(1,150);edge(0,200);CHECK(!events);poll(200);CHECK(events==1&&!event_hold&&event_started==100&&event_epoch==7);
 reset();edge(1,100);poll(100);poll(2099);CHECK(!events);poll(2100);poll(5000);CHECK(events==1&&event_hold&&event_started==100);edge(0,5200);poll(5200);CHECK(events==1);
 reset();edge(1,100);edge(0,2300);poll(2400);CHECK(events==1&&event_hold);
 reset();edge(1,0xfffffff0);edge(0,40);poll(40);CHECK(events==1&&event_started==0xfffffff0);
 reset();edge(1,100);edge(0,110);poll(110);CHECK(!events);
 reset();edge(1,100);epoch=8;edge(0,200);poll(200);CHECK(!events);
 reset();edge(1,100);poll(100);epoch=8;poll(2200);CHECK(!events);
 reset();clock_ok=0;edge(1,100);clock_ok=1;edge(0,200);poll(200);CHECK(!events&&(pwn_owned_board_faults&PWN_BOARD_EDGE_CLOCK_MISSING));
 reset();edge(1,100);poll(100);clock_ok=0;poll(2200);CHECK(!events&&(pwn_owned_board_faults&PWN_BOARD_EDGE_CLOCK_MISSING));
 reset();for(int i=0;i<10;i++)edge(!(i&1),100+i*100);poll(1200);CHECK(!events&&(pwn_owned_board_faults&PWN_BOARD_INPUT_OVERFLOW));
 reset();accepted=0;edge(1,100);edge(0,200);poll(200);CHECK(pwn_owned_board_faults&PWN_BOARD_INPUT_REJECTED);
 reset();uint8_t p[16]={3};p[15]=3;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS&&notifies==1&&reply[1]==83&&reply[2]==1&&reply[15]==87);
 battery_percent=101;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS&&notifies==1&&battery_pending);battery_percent=83;battery_valid=0;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS&&notifies==1&&battery_pending);battery_valid=1;
 p[0]=1;p[15]=1;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_ATTR_NOT_FOUND);p[0]=3;p[15]=2;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_VALUE_NOT_ALLOWED);p[15]=3;CHECK(runtime_stock_uart(1,1,2,0,16,p,NULL)==APP_RESULT_APP_ERR);
 reset();runtime_stock_single(0x11);CHECK(display_count==1&&display[0][4]==6&&display[0][5]==0x5b&&display[0][6]==0&&display[0][7]==0x4f&&display[0][8]==0x66);
 reset();time_ok=0;runtime_stock_single(0x11);CHECK(!display_count&&(pwn_owned_board_faults&PWN_BOARD_TIME_MISSING));time_ok=1;
 for(percent=0;percent<=100;percent++){reset();runtime_stock_hold(0x12,0,0);CHECK(display_count==1);CHECK(display[0][7]==glyph((char)('0'+percent%10)));CHECK(display[0][6]==glyph(percent>=10?(char)('0'+percent/10%10):' '));CHECK(display[0][5]==glyph(percent==100?'1':' '));}percent=83;
 reset();runtime_stock_hold(0x12,0,0);CHECK(display_count==1);reset();battery_valid=0;runtime_stock_hold(0x12,0,0);CHECK(!display_count&&(pwn_owned_board_faults&PWN_BOARD_BATTERY_MISSING));
 reset();edge(1,100);poll(100);updating=1;pwn_owned_board_cancel_input();runtime_display(frame,16);runtime_stock_single(0x11);runtime_stock_hold(0x12,0,0);poll(2200);CHECK(!events&&!display_count&&(pwn_owned_board_faults&PWN_BOARD_UPDATE_BUSY));
 updating=0;poll(2300);CHECK(!events&&input_quarantine);edge(0,2400);poll(2400);CHECK(!events&&!input_quarantine);edge(1,2500);edge(0,2600);poll(2600);CHECK(events==1&&event_started==2500);
 reset();edge(1,100);edge(0,200);updating=1;pwn_owned_board_cancel_input();updating=0;poll(300);CHECK(!events&&!edge_count);
 reset();updating=1;pwn_owned_board_cancel_input();clock_ok=0;edge(1,100);edge(0,200);CHECK(!edge_count&&!(pwn_owned_board_faults&PWN_BOARD_EDGE_CLOCK_MISSING));updating=0;poll(300);CHECK(!events);
 reset();mask=1;pwn_owned_board_cancel_input();CHECK(mask==1&&!edge_count&&!button_down);mask=0;
 reset();runtime_display(frame,16);runtime_display(frame,16);poll(0);CHECK(wire_count==16);updating=1;poll(10);CHECK(wire_count==18&&!display_count&&!display_offset);updating=0;poll(20);CHECK(wire_count==18);
 reset();runtime_display(frame,16);updating=1;poll(0);updating=0;poll(10);CHECK(!wire_count&&!display_count);
 reset();battery_valid=1;updating=1;uint32_t old_notifies=notifies;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS&&notifies==old_notifies&&battery_pending);updating=0;
 start_real_provider();uint8_t pct=0xa5,chg=0xa5;CHECK(!pwn_owned_battery_status(&pct,&chg)&&pct==0xa5&&chg==0xa5);adc_mv=3800;collect();CHECK(pwn_owned_battery_status(&pct,&chg)&&pct==50&&chg==1&&adc_reads==10&&pmic_writes==19);CHECK(transaction_count==41&&transactions[0]==10&&transactions[1]==8&&transactions[2]==2&&transactions[3]==0x82);CHECK(pmic_reg2==0x21);now=2501;CHECK(!pwn_owned_battery_status(&pct,&chg));
 start_real_provider();pmic_id=0xd5;collect();CHECK(!pmic_writes&&!adc_reads&&!pwn_owned_battery_status(&pct,&chg));
 start_real_provider();i2c_ok=0;collect();CHECK(!pmic_writes&&!adc_reads&&!pwn_owned_battery_status(&pct,&chg));
 start_real_provider();*(volatile uint32_t*)&I2C0->IC_STATUS=0;collect();CHECK(!transaction_count&&!pmic_writes&&!adc_reads);
 start_real_provider();calibration_ok=0;collect();CHECK(!transaction_count&&!adc_reads&&(pwn_owned_board_faults&PWN_BOARD_BATTERY_MISSING));
 start_real_provider();adc_done=0;poll(0);poll(100);poll(349);CHECK(adc_waiting);poll(350);CHECK(!adc_waiting&&!battery_valid&&(pwn_owned_board_faults&PWN_BOARD_BATTERY_MISSING));
 start_real_provider();adc_ok=0;poll(0);poll(100);poll(120);CHECK(!battery_valid&&!adc_waiting&&(pwn_owned_board_faults&PWN_BOARD_BATTERY_MISSING));
 start_real_provider();adc_mv=3701;pmic_status=0;collect();CHECK(pwn_owned_battery_status(&pct,&chg)&&pct==20&&chg==0);
 start_real_provider();for(unsigned i=0;i<25;i++){adc_mv=i==6?0:i==24?4300:3800;poll(i*20);}CHECK(pwn_owned_battery_status(&pct,&chg)&&pct==50);
 start_real_provider();uint32_t count_before=notifies;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS&&battery_pending&&notifies==count_before);adc_mv=3800;collect();CHECK(!battery_pending&&notifies==count_before+1&&reply[1]==50&&reply[2]==1&&reply[15]==54);
 start_real_provider();count_before=notifies;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS);source_peer=2;collect();CHECK(!battery_pending&&notifies==count_before);
 start_real_provider();count_before=notifies;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS);epoch=8;collect();CHECK(!battery_pending&&notifies==count_before);
 start_real_provider();updating=1;collect();CHECK(!pmic_writes&&!adc_reads&&!pwn_owned_battery_status(&pct,&chg));
 start_real_provider();adc_mv=3800;collect();updating=1;for(unsigned i=0;i<20;i++)poll(1380+i*20);CHECK(!pwn_owned_battery_status(&pct,&chg)&&pmic_writes==19&&!adc_waiting&&!adc_samples);
 start_real_provider();poll(0xfffffff0u);CHECK(!adc_waiting&&charger_next==84);poll(83);CHECK(!adc_waiting);poll(84);CHECK(adc_waiting);poll(104);CHECK(adc_reads==1);
 start_real_provider();adc_mv=3800;poll(0);poll(100);poll(120);poll(140);CHECK(adc_waiting&&adc_samples==1);updating=1;pwn_owned_board_cancel_input();CHECK(!adc_waiting&&!adc_samples&&!battery_valid);unsigned previous_reads=adc_reads,previous_writes=pmic_writes;for(unsigned i=0;i<20;i++)poll(60+i*20);CHECK(adc_reads==previous_reads&&pmic_writes==previous_writes);updating=0;for(unsigned i=0;i<20;i++)poll(1000+i*20);CHECK(pwn_owned_battery_status(&pct,&chg)&&pct==50&&adc_reads==previous_reads+10&&pmic_writes==19);
 start_real_provider();write_ok=0;collect();for(unsigned i=0;i<5;i++)poll(1000+i*1000);CHECK(pmic_writes==1&&transaction_count==4&&!adc_reads&&!pwn_owned_battery_status(&pct,&chg));
 start_real_provider();count_before=notifies;CHECK(runtime_stock_uart(2,1,2,0,16,p,NULL)==APP_RESULT_SUCCESS);current_conn=3;collect();CHECK(!battery_pending&&notifies==count_before);
 start_real_provider();calibration_ok=2;adc_mv=3800;collect();CHECK(adc_mode==2&&pwn_owned_battery_status(&pct,&chg));
 start_real_provider();inject_down=1;poll(90);CHECK(button_down&&button_started==100&&!events);poll(2099);CHECK(!events);poll(2100);CHECK(events==1&&event_hold&&event_started==100);
 reset();uint8_t untouched=0xa5;mask=1;CHECK(!pwn_owned_charger_read(8,&untouched)&&untouched==0xa5&&!transaction_count);CHECK(!pwn_owned_charger_write(2,pmic_reg2|0x80)&&!pmic_writes);mask=0;
 context=0;CHECK(!pwn_owned_charger_read(8,&untouched)&&untouched==0xa5&&!transaction_count);context=1;updating=1;CHECK(!pwn_owned_charger_read(8,&untouched)&&!transaction_count);CHECK(!pwn_owned_charger_write(2,pmic_reg2|0x80)&&!pmic_writes);updating=0;
 i2c_ok=0;CHECK(!pwn_owned_charger_read(8,&untouched)&&untouched==0xa5);i2c_ok=1;write_ok=0;CHECK(!pwn_owned_charger_write(2,pmic_reg2|0x80)&&pmic_writes==1);write_ok=1;CHECK(!pwn_owned_charger_write(2,pmic_reg2|0x80)&&pmic_writes==1);CHECK(pwn_owned_charger_read(8,&untouched)&&untouched==pmic_status);
 printf("Owned board PASS: %u assertions, actual C/SDK types; register/SDK/ADC/edge-clock/wall-time boundaries modeled; actual battery pipeline.\n",checks);munmap(memory,0x30000);return 0;
}
static void uart_bytes(const char *text){assert(rx_at==rx_count);rx_at=0;rx_count=(unsigned)strlen(text);assert(rx_count<=sizeof(rx_bytes));memcpy(rx_bytes,text,rx_count);}
static void __attribute__((unused)) uart_line(const char *text,uint32_t ms){unsigned previous=rx_reads;uart_bytes(text);poll(ms);CHECK(rx_reads-previous<=8);}
#if PWNRING_BENCH_UART_INPUT
static int logged(const char *text){for(unsigned i=0;i<log_count;i++)if(strstr(logs[i],text))return 1;return 0;}
static void sync_at(uint32_t ms){unsigned before=geometry_calls;uart_line("\nSYNC\n",ms);CHECK(bench_synced&&!bench_down&&logged("ACK cmd=1")&&geometry_calls==before+2);}
static void uart_cases(void){
 reset();sync_at(10);uart_line("DOWN\n",100);CHECK(bench_down&&button_down&&!events);poll(2200);CHECK(!events);uart_line("UP\n",2300);CHECK(events==1&&event_hold&&event_started==100&&event_epoch==7&&logged("ACK cmd=3"));CHECK(!pmic_writes&&!adc_reads);
 reset();sync_at(10);uart_line("DOWN\n",100);uart_line("UP\n",200);CHECK(events==1&&!event_hold&&event_started==100);
 for(unsigned i=0;i<6;i++){static const uint32_t spans[]={19,20,1749,1750,1999,2000};reset();sync_at(1);uart_line("DOWN\n",100);uart_line("UP\n",100+spans[i]);CHECK(events==(i==1||i==2||i==5));if(events)CHECK(event_hold==(i==5));}
 reset();uart_line("DOWN\n",1);CHECK(!events&&!bench_synced&&logged("REJECT reason=1"));sync_at(10);CHECK(!events);
 reset();sync_at(10);uart_line("UP\n",20);CHECK(!events&&!bench_synced&&logged("REJECT reason=3"));
 reset();sync_at(10);uart_line("DOWN\n",100);uart_line("DOWN\n",200);CHECK(!events&&!button_down&&!bench_synced&&logged("REJECT reason=3"));uart_line("UP\n",2300);CHECK(!events);
 const char *bad[]={"BOGUS\n","DOWN\r\n","down\n","D\n","SYNCX\n"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){reset();sync_at(1);uart_line(bad[i],10);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=2"));}
 reset();sync_at(1);uart_line("DOWN\nUP\n",10);CHECK(!events&&!button_down&&!bench_synced&&logged("REJECT reason=9"));
 reset();uart_line("SYNC\nDOWN\n",1);CHECK(bench_synced&&!bench_down&&!events&&rx_at==rx_count&&geometry_calls==2);
 reset();sync_at(1);uart_line("D",10);uart_line("OWN\n",11);CHECK(button_down&&bench_down&&button_started==11);uart_line("UP\n",2111);CHECK(events==1&&event_hold&&event_started==11);
 reset();sync_at(1);uart_line("D",10);poll(261);CHECK(!bench_synced&&!events&&logged("REJECT reason=a"));
 reset();sync_at(1);uart_line("DOWN\n",10);poll(5011);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=a"));
 reset();sync_at(1);uart_line("DOWN\n",10);epoch++;poll(20);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=4"));uart_line("UP\n",2210);CHECK(!events);
 reset();sync_at(1);clock_race=1;uart_line("DOWN\n",10);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=4"));
 reset();sync_at(1);clock_ok=0;uart_line("DOWN\n",10);CHECK(!events&&!bench_synced&&(pwn_owned_board_faults&PWN_BOARD_EDGE_CLOCK_MISSING)&&logged("REJECT reason=5"));clock_ok=1;
 reset();sync_at(1);edge_count=8;uart_line("DOWN\n",10);CHECK(!events&&!bench_synced&&(pwn_owned_board_faults&PWN_BOARD_INPUT_OVERFLOW)&&logged("REJECT reason=6"));
 for(unsigned i=0;i<5;i++){static const uint32_t errors[]={UART_FLAG_RX_OVERRUN,UART_FLAG_RX_PARITY_ERR,UART_FLAG_RX_FRAME_ERR,UART_FLAG_RX_BREAK_ERR,UART_FLAG_RX_FIFO_ERR};reset();sync_at(1);uart_line("DOWN\n",10);rx_error=errors[i];poll(20);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=7"));}
 reset();sync_at(1);rx_forced_len=33;poll(10);CHECK(!events&&!bench_synced&&logged("REJECT reason=7"));
 reset();sync_at(1);uart_line("DOWN\n",10);updating=1;poll(20);CHECK(!events&&!bench_synced&&!button_down);updating=0;poll(30);CHECK(logged("REJECT reason=8"));sync_at(40);CHECK(!events);
 reset();sync_at(1);uart_line("DOWN\n",10);mask=1;pwn_owned_board_cancel_input();CHECK(mask==1&&!bench_down&&!bench_synced);mask=0;uart_bytes("UP\n");poll(30);CHECK(!events&&rx_at==rx_count);sync_at(40);
 reset();sync_at(1);accepted=0;uart_line("DOWN\n",10);uart_line("UP\n",100);CHECK(pwn_owned_board_faults&PWN_BOARD_INPUT_REJECTED);CHECK(events==1);
 reset();sync_at(1);unsigned reads=rx_reads;uart_line("ABCDEFGHIJKLMNOP",10);CHECK(rx_reads-reads<=8&&!events&&!bench_synced);
 reset();sync_at(1);uart_line("DOWN\n",0xfffffff0);uart_line("UP\n",84);CHECK(events==1&&!event_hold&&event_started==0xfffffff0);
 reset();sync_at(1);clock_lock_race=1;uart_line("DOWN\n",10);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=4"));
 reset();clock_ok=0;uart_line("SYNC\n",10);CHECK(!events&&!bench_synced&&!geometry_calls&&logged("REJECT reason=5"));
 reset();sync_at(1);uart_line("DOWN\n",10);uart_line("SYNC\n",2210);CHECK(!events&&!button_down&&bench_synced&&geometry_calls==4);uart_line("UP\n",2220);CHECK(!events&&logged("REJECT reason=3"));
 /* LSR reads clear ALL errors: parity/frame/break must survive queued display TX. */
 for(unsigned i=0;i<3;i++){static const unsigned errors[]={UART_FLAG_RX_PARITY_ERR,UART_FLAG_RX_FRAME_ERR,UART_FLAG_RX_BREAK_ERR};reset();sync_at(1);uart_line("DOWN\n",10);uint8_t frame[16]={0};runtime_display(frame,16);rx_error=errors[i];uart_bytes("UP\n");poll(2210);CHECK(!events&&!bench_synced&&!button_down&&logged("REJECT reason=7")&&wire_count==16);}
 /* A new error after the entry snapshot must be checked before the affected byte. */
 for(unsigned byte=0;byte<5;byte++){reset();sync_at(1);inject_lsr_at=lsr_reads+2+byte;inject_lsr_error=UART_FLAG_RX_FRAME_ERR;uart_line("DOWN\n",10);CHECK(!events&&!bench_down&&!button_down&&!bench_synced&&logged("REJECT reason=7"));}
 reset();sync_at(1);uart_line("DOWN\n",10);inject_lsr_at=lsr_reads+4;inject_lsr_error=UART_FLAG_RX_PARITY_ERR;uart_line("UP\n",2210);CHECK(!events&&!bench_down&&!button_down&&!bench_synced&&logged("REJECT reason=7"));
 reset();sync_at(1);uart_line("DOWN\n",10);updating=1;rx_error=UART_FLAG_RX_BREAK_ERR;poll(20);CHECK(bench_rx_errors==UART_FLAG_RX_BREAK_ERR&&!events);updating=0;poll(30);CHECK(!bench_rx_errors&&!bench_synced&&logged("REJECT reason=7"));
 reset();sync_at(1);unsigned before_context=rx_reads;context=0;uart_bytes("DOWN\n");poll(10);CHECK(rx_reads==before_context&&!events);context=1;model_rx_clear(UART0);
}
#endif
int main(void){
 baseline_board_tests();
 void *memory=mmap((void*)0x40000000,0x30000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);assert(memory==(void*)0x40000000);
#if PWNRING_BENCH_UART_INPUT
 uart_cases();
#else
 reset();uart_bytes("SYNC\nDOWN\nUP\n");poll(100);CHECK(!rx_reads&&!events&&UART_RX_PIN==33);
#endif
 printf("Bench UART flag%u PASS: %u cumulative assertions; RX/clock/SDK/LOG modeled; no devices.\n",PWNRING_BENCH_UART_INPUT,checks);munmap(memory,0x30000);return 0;
}
