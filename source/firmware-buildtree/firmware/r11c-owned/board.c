/* Source-owned current R11C board. No original application/ROM entry calls. */
#include "board.h"
#include "owned_ble.h"
#include "owned_update.h"
#include "owned_charger_policy.h"
#include "owned_device.h"
#include "platform.h"
#include "platform_utils.h"
#include "trace.h"
#include "rtl876x_uart.h"
#include "rtl876x_gpio.h"
#include "rtl876x_pinmux.h"
#include "rtl876x_rcc.h"
#include "rtl876x_nvic.h"
#include "rtl876x_adc.h"
#include "rtl876x_i2c.h"
#include "gap.h"
#include <stddef.h>
#if PWNRING_BENCH_UART_INPUT
#include "flash_device.h"
static int bench_led_start(uint32_t now_ms);
#include "rtl876x_wdg.h"
#endif
_Static_assert(UART0_TX==35 && UART0_RX==36 && DWGPIO==90 && GPIO9_IRQn==29,"Pinned board pinmux/IRQ");
_Static_assert(sizeof(UART_InitTypeDef)==28,"Source UART ABI");
_Static_assert(offsetof(GPIO_InitTypeDef,GPIO_DebounceTime)==28,"Source GCC GPIO ABI, not native packed blob");
int qring_button_produce(int,unsigned,short,short,uint32_t,uint32_t);
int orbit_runtime_owner(unsigned conn);
static void charger_led_poll(uint32_t now_ms);
volatile uint32_t pwn_owned_board_faults;
static uint8_t initialized;
/* Pinned display wire/defaults:55 aa +16B; brightness3/21; rotation0. */
static uint8_t display[4][18],display_head,display_count,display_tx_fault;
struct edge {uint32_t ms,epoch;uint8_t high;};
static volatile struct edge edges[8];
static volatile uint8_t edge_head,edge_count,input_overflow,last_level,input_quarantine;
static uint8_t button_down,hold_sent;
static uint32_t button_started,button_epoch,gpio_mask;
#if PWNRING_BENCH_UART_INPUT
/* Trusted bench substitute, not exact electrical edge arrival timing. */
static uint8_t bench_synced,bench_down,bench_used,bench_flush,bench_pending_reject,bench_have_epoch;
static char bench_line[4];
static uint32_t bench_epoch,bench_line_at,bench_down_at,bench_rx_errors;
static uint8_t bench_reset_pending;
static uint32_t bench_sync_at,bench_reset_at,bench_reset_epoch;
#define BENCH_RX_ERROR_MASK (UART_FLAG_RX_OVERRUN|UART_FLAG_RX_PARITY_ERR|UART_FLAG_RX_FRAME_ERR|UART_FLAG_RX_BREAK_ERR|UART_FLAG_RX_FIFO_ERR)
static uint32_t bench_read_lsr(void){
#ifdef PWNRING_OWNED_HOST_TEST
 extern uint32_t pwn_bench_test_lsr_read(void);return pwn_bench_test_lsr_read();
#else
 return UART0->LSR;
#endif
}
static void bench_reset_locked(void){bench_synced=bench_down=bench_used=bench_reset_pending=0;bench_flush=1;}
static void bench_clear_input_locked(void){
 edge_head=edge_count=input_overflow=0;button_down=hold_sent=0;input_quarantine=1;
}
static void bench_reject(unsigned reason){
 uint32_t mask=runtime_irq_lock();bench_reset_locked();bench_clear_input_locked();bench_pending_reject=0;runtime_irq_unlock(mask);
 UART_ClearRxFIFO(UART0);bench_flush=0;
 DBG_DIRECT("PWNBENCH07 REJECT reason=%x",reason);
}
static int bench_stamp(uint32_t *epoch,uint32_t *ms){
 *epoch=runtime_current_epoch();
 if(!pwn_owned_edge_clock_ms(ms)){pwn_owned_board_faults|=PWN_BOARD_EDGE_CLOCK_MISSING;bench_reject(5);return 0;}
 if(*epoch!=runtime_current_epoch()){bench_reject(4);return 0;}
 return 1;
}
/* Recent SYNC gates the request; the ten-second cleanup interval is not SYNC age. */
static int bench_reset_idle(uint32_t epoch){
 uint32_t mask=runtime_irq_lock();
 int idle=!bench_down&&!button_down&&!edge_count&&!input_overflow;
 runtime_irq_unlock(mask);
 if(mask||!idle||!initialized||!pwn_owned_app_context()||pwn_owned_update_busy())return 0;
 return !bench_rx_errors&&!UART_GetRxFIFODataLen(UART0)&&!GPIO_ReadInputDataBit(gpio_mask)&&epoch==runtime_current_epoch();
}
static void bench_reset_poll(uint32_t now_ms){
 if(!bench_reset_pending)return;
 if(!bench_synced||!bench_reset_idle(bench_reset_epoch)){bench_reject(11);return;}
 if((uint32_t)(now_ms-bench_reset_at)<10000u)return;
 /* Consume before the public API; an unexpected return must not retry. */
 bench_reset_pending=bench_synced=0;
 WDG_SystemReset(RESET_ALL,UART_CMD_RESET);
}
static void bench_uart_poll(uint32_t now_ms){
 if(bench_reset_pending)return;

 if(bench_rx_errors||UART_GetRxFIFODataLen(UART0)>UART_RX_FIFO_SIZE){bench_rx_errors=0;bench_reject(7);return;}
 uint32_t epoch=runtime_current_epoch();
 if(!bench_have_epoch){bench_have_epoch=1;bench_epoch=epoch;}
 else if(bench_epoch!=epoch){
  bench_epoch=epoch;
  if(bench_synced||bench_down||bench_used){bench_reject(4);return;}
  bench_reset_locked();
 }
 if(bench_flush){
  UART_ClearRxFIFO(UART0);bench_flush=0;
  if(bench_pending_reject){unsigned reason=bench_pending_reject;bench_pending_reject=0;DBG_DIRECT("PWNBENCH07 REJECT reason=%x",reason);}
  return;
 }
 if((bench_used&&(uint32_t)(now_ms-bench_line_at)>250)||
    (bench_down&&(uint32_t)(now_ms-bench_down_at)>5000)){bench_reject(10);return;}
 for(unsigned budget=0;budget<8&&UART_GetRxFIFODataLen(UART0);budget++){
  bench_rx_errors|=bench_read_lsr()&BENCH_RX_ERROR_MASK;
  if(bench_rx_errors){bench_rx_errors=0;bench_reject(7);return;}
  uint8_t byte=UART_ReceiveByte(UART0);
  if(byte!='\n'){
   if(byte<'A'||byte>'Z'||bench_used==sizeof(bench_line)){bench_reject(2);return;}
   if(!bench_used)bench_line_at=now_ms;
   bench_line[bench_used++]=(char)byte;continue;
  }
  if(!bench_used)continue; /* Host's leading LF discards no command. */
  unsigned cmd=bench_used==4&&bench_line[0]=='S'&&bench_line[1]=='Y'&&bench_line[2]=='N'&&bench_line[3]=='C'?1:
               bench_used==4&&bench_line[0]=='D'&&bench_line[1]=='O'&&bench_line[2]=='W'&&bench_line[3]=='N'?2:
               bench_used==2&&bench_line[0]=='U'&&bench_line[1]=='P'?3:
               bench_used==4&&bench_line[0]=='R'&&bench_line[1]=='S'&&bench_line[2]=='E'&&bench_line[3]=='T'?4:
               bench_used==4&&bench_line[0]=='L'&&bench_line[1]=='E'&&bench_line[2]=='D'&&bench_line[3]=='S'?5:0;
  bench_used=0;
  if(!cmd){bench_reject(2);return;}
  if(cmd!=1&&!bench_synced){bench_reject(1);return;}
  if(cmd!=1&&UART_GetRxFIFODataLen(UART0)){bench_reject(9);return;}
  if((cmd==2&&bench_down)||(cmd==3&&!bench_down)){bench_reject(3);return;}
  uint32_t captured_epoch,ms;if(!bench_stamp(&captured_epoch,&ms))return;
  if(cmd==5){
   if((uint32_t)(now_ms-bench_sync_at)>5000u||!bench_reset_idle(captured_epoch)||!bench_led_start(now_ms)){bench_reject(12);return;}
   bench_synced=0;
   DBG_DIRECT("PWNBENCH07 ACK cmd=%x epoch=%x ms=%x",cmd,captured_epoch,ms);return;
  }
  if(cmd==4){
   if((uint32_t)(now_ms-bench_sync_at)>5000u||!bench_reset_idle(captured_epoch)){bench_reject(11);return;}
   bench_reset_at=now_ms;bench_reset_epoch=captured_epoch;bench_reset_pending=1;
   DBG_DIRECT("PWNBENCH07 ACK cmd=%x epoch=%x ms=%x",cmd,captured_epoch,ms);return;
  }
  uint32_t mask=runtime_irq_lock();
  if(captured_epoch!=runtime_current_epoch()){runtime_irq_unlock(mask);bench_reject(4);return;}
  if(cmd==1){bench_clear_input_locked();bench_synced=1;bench_down=0;bench_epoch=captured_epoch;bench_sync_at=now_ms;}
  else {
   if(edge_count==8){pwn_owned_board_faults|=PWN_BOARD_INPUT_OVERFLOW;runtime_irq_unlock(mask);bench_reject(6);return;}
   unsigned tail=(edge_head+edge_count)&7;edges[tail].ms=ms;edges[tail].epoch=captured_epoch;edges[tail].high=cmd==2;edge_count++;
   bench_down=cmd==2;if(bench_down)bench_down_at=ms;
  }
  runtime_irq_unlock(mask);
  if(cmd==1){
   UART_ClearRxFIFO(UART0);bench_flush=0;bench_pending_reject=0;
   uint32_t addr=flash_get_bank_addr(FLASH_FTL),size=flash_get_bank_size(FLASH_FTL);
   DBG_DIRECT("PWNBENCH07 FTL addr=%x size=%x",addr,size);
#if PWNRING_UPDATE_ADMISSION_DIAGNOSTIC
   pwn_owned_update_layout_report_request();
#endif
  }
  DBG_DIRECT("PWNBENCH07 ACK cmd=%x epoch=%x ms=%x",cmd,captured_epoch,ms);return;
 }
}
#endif
static void battery_init(void);
static void battery_poll(uint32_t now_ms);
static void battery_quiesce(void);
static int battery_packet(uint8_t packet[16]);
#if PWNRING_BENCH_UART_INPUT
static void battery_live_report(uint32_t now_ms);
#endif
static uint8_t battery_pending;
static struct pwn_owned_link battery_request;


static void disable_polled_irq(IRQn_Type irq){
 NVIC_InitTypeDef disabled={irq,3,DISABLE};NVIC_Init(&disabled);NVIC_ClearPendingIRQ(irq);
}
void pwn_owned_board_init(void){
 UART_InitTypeDef uart;GPIO_InitTypeDef gpio;NVIC_InitTypeDef irq;
 if(initialized)return;
 disable_polled_irq(UART0_IRQn);disable_polled_irq(I2C0_IRQn);disable_polled_irq(ADC_IRQn);
 Pad_Config(UART_TX_PIN,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_NONE,PAD_OUT_DISABLE,PAD_OUT_LOW);
 Pad_Config(UART_RX_PIN,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_UP,PAD_OUT_DISABLE,PAD_OUT_LOW);
 Pinmux_Config(UART_TX_PIN,UART0_TX);Pinmux_Config(UART_RX_PIN,UART0_RX);
 RCC_PeriphClockCmd(APBPeriph_UART0,APBPeriph_UART0_CLOCK,ENABLE);
 UART_StructInit(&uart);
#if PWNRING_BENCH_UART_INPUT
 uart.UART_Div=2;uart.UART_Ovsr=5;uart.UART_OvsrAdj=0;
#else
 uart.UART_Div=271;uart.UART_Ovsr=10;uart.UART_OvsrAdj=586;
#endif
 uart.UART_DmaEn=8;uart.UART_TxDmaEn=0;uart.UART_RxDmaEn=0;
 UART_Init(UART0,&uart);UART_INTConfig(UART0,128,DISABLE);NVIC_ClearPendingIRQ(UART0_IRQn);
#if PWNRING_BENCH_UART_INPUT
 UART_ClearRxFIFO(UART0);bench_reset_locked();
#endif
 Pad_Config(PWNRING_BUTTON_PIN,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_DOWN,PAD_OUT_DISABLE,PAD_OUT_LOW);
 Pinmux_Config(PWNRING_BUTTON_PIN,DWGPIO);
 RCC_PeriphClockCmd(APBPeriph_GPIO,APBPeriph_GPIO_CLOCK,ENABLE);
 gpio_mask=GPIO_GetPin(PWNRING_BUTTON_PIN);GPIO_StructInit(&gpio);
 gpio.GPIO_Pin=gpio_mask;gpio.GPIO_Mode=GPIO_Mode_IN;gpio.GPIO_ITCmd=ENABLE;
 gpio.GPIO_ITTrigger=GPIO_INT_Trigger_EDGE;gpio.GPIO_ITPolarity=GPIO_INT_POLARITY_ACTIVE_HIGH;
 gpio.GPIO_ITDebounce=GPIO_INT_DEBOUNCE_DISABLE;gpio.GPIO_ControlMode=GPIO_SOFTWARE_MODE;gpio.GPIO_DebounceTime=1;
 GPIO_Init(&gpio);last_level=GPIO_ReadInputDataBit(gpio_mask);
 if(last_level)GPIO->INTPOLARITY&=~gpio_mask;else GPIO->INTPOLARITY|=gpio_mask;
 GPIO_ClearINTPendingBit(gpio_mask);GPIO_MaskINTConfig(gpio_mask,DISABLE);GPIO_INTConfig(gpio_mask,ENABLE);
 irq.NVIC_IRQChannel=GPIO9_IRQn;irq.NVIC_IRQChannelPriority=3;irq.NVIC_IRQChannelCmd=ENABLE;
 battery_init();initialized=1;NVIC_Init(&irq);
#if PWNRING_BENCH_UART_INPUT
 DBG_DIRECT("PWNBENCH07 UART rx=%x baud=%x",(unsigned)UART_RX_PIN,2000000u);
#endif
}
unsigned runtime_brightness_on(void){return 3;}
unsigned runtime_brightness_off(void){return 21;}
int pwn_owned_display_submit(const uint8_t *frame,unsigned size){
 if(!initialized||!pwn_owned_app_context()){pwn_owned_board_faults|=PWN_BOARD_BAD_CONTEXT;return PWN_DISPLAY_BLOCKED;}
 if(pwn_owned_update_busy()){pwn_owned_board_faults|=PWN_BOARD_UPDATE_BUSY;return PWN_DISPLAY_BLOCKED;}
 if(!frame||size!=16||display_tx_fault)return PWN_DISPLAY_BLOCKED;
 if(display_count==4){pwn_owned_board_faults|=PWN_BOARD_DISPLAY_FULL;return PWN_DISPLAY_FULL;}
 uint8_t *out=display[(display_head+display_count)&3];out[0]=0x55;out[1]=0xaa;
 for(unsigned i=0;i<16;i++)out[i+2]=frame[i];display_count++;return PWN_DISPLAY_COPIED;
}
void runtime_display(const uint8_t *frame,unsigned size){
 /* A newer copied legacy frame supersedes an unqueued indicator. */
 if(pwn_owned_display_submit(frame,size)==PWN_DISPLAY_COPIED)pwn_owned_device_cancel_pending();
}
void GPIO9_Handler(void){
 if(!initialized||GPIO_GetINTStatus(gpio_mask)!=SET)return;
 uint8_t high=GPIO_ReadInputDataBit(gpio_mask);uint32_t ms,epoch;
 if(high)GPIO->INTPOLARITY&=~gpio_mask;else GPIO->INTPOLARITY|=gpio_mask;
 GPIO_ClearINTPendingBit(gpio_mask);
 if(high==last_level)return;
 last_level=high;
 if(input_quarantine||pwn_owned_update_busy())return;
 epoch=runtime_current_epoch();
 if(!pwn_owned_edge_clock_ms(&ms)||epoch!=runtime_current_epoch()){pwn_owned_board_faults|=PWN_BOARD_EDGE_CLOCK_MISSING;input_overflow=1;return;}
 if(edge_count==8){input_overflow=1;pwn_owned_board_faults|=PWN_BOARD_INPUT_OVERFLOW;return;}
 unsigned tail=(edge_head+edge_count)&7;edges[tail].ms=ms;edges[tail].epoch=epoch;edges[tail].high=high;edge_count++;
}
void pwn_owned_board_cancel_input(void){
 uint32_t mask=runtime_irq_lock();
 edge_head=edge_count=input_overflow=0;input_quarantine=1;button_down=hold_sent=0;
#if PWNRING_BENCH_UART_INPUT
 if(bench_synced||bench_down||bench_used)bench_pending_reject=8;bench_reset_locked();
#endif
 runtime_irq_unlock(mask);
 /* Updater entry is APP-owned. Never call an opaque driver under a saved mask. */
 if(!mask&&pwn_owned_update_busy()&&pwn_owned_app_context())battery_quiesce();
}
static int next_edge(struct edge *out){
 uint32_t mask=runtime_irq_lock();int found=edge_count!=0;
 if(found){out->ms=edges[edge_head].ms;out->epoch=edges[edge_head].epoch;out->high=edges[edge_head].high;edge_head=(edge_head+1)&7;edge_count--;}
 runtime_irq_unlock(mask);return found;
}
void pwn_owned_board_poll(uint32_t now_ms){
 if(!initialized||!pwn_owned_app_context()){
#if PWNRING_BENCH_UART_INPUT
  bench_reset_pending=0;
#endif
  pwn_owned_board_faults|=PWN_BOARD_BAD_CONTEXT;return;}
#if PWNRING_BENCH_UART_INPUT
 uint32_t bench_status=bench_read_lsr();bench_rx_errors|=bench_status&BENCH_RX_ERROR_MASK;
 bench_reset_poll(now_ms);
#endif
 if(pwn_owned_update_busy()){
  display_count=0;pwn_owned_board_cancel_input();return;
 }
 if(display_count&&UART_GetFlagStatus(UART0,UART_FLAG_TX_FIFO_EMPTY)==SET){
  UART_SendData(UART0,display[display_head],16);
  /* Match stock 16+2 framing within one APP visit. At 9600 baud 16 8N1 bytes need under 17 ms. */
  unsigned wait=200;
  while(wait&&UART_GetFlagStatus(UART0,UART_FLAG_TX_FIFO_EMPTY)!=SET){--wait;platform_delay_us(100);}
  if(wait){
   UART_SendData(UART0,display[display_head]+16,2);
   display_head=(display_head+1)&3;display_count--;
  }else{display_count=0;display_tx_fault=1;pwn_owned_board_faults|=PWN_BOARD_DISPLAY_TIMEOUT;}
 }
 battery_poll(now_ms);
 charger_led_poll(now_ms);
#if PWNRING_BENCH_UART_INPUT
 battery_live_report(now_ms);
#endif
 if(battery_pending){
  struct pwn_owned_link current;uint8_t packet[16];
  int same=runtime_link()==2&&runtime_connection()==battery_request.conn&&
   pwn_owned_link_snapshot(battery_request.conn,&current)&&current.conn==battery_request.conn&&current.epoch==battery_request.epoch;
  for(unsigned i=0;same&&i<7;i++)if(current.peer[i]!=battery_request.peer[i])same=0;
  if(!same)battery_pending=0;
  else if(battery_packet(packet)){battery_pending=0;runtime_notify(packet);}
 }
 if(input_quarantine){
  if(GPIO_ReadInputDataBit(gpio_mask))return;
  uint32_t mask=runtime_irq_lock();input_quarantine=0;runtime_irq_unlock(mask);
 }
 #if PWNRING_BENCH_UART_INPUT
 bench_uart_poll(now_ms);
#endif
 uint32_t mask=runtime_irq_lock();unsigned lost=input_overflow;
 if(lost){edge_head=edge_count=input_overflow=0;}
 runtime_irq_unlock(mask);if(lost)button_down=0;
 struct edge edge;
 for(unsigned budget=0;budget<8&&next_edge(&edge);budget++){
  if(edge.epoch!=runtime_current_epoch()){button_down=0;continue;}
  if(edge.high){button_down=1;hold_sent=0;button_started=edge.ms;button_epoch=edge.epoch;}
  else if(button_down){
   button_down=0;uint32_t elapsed=edge.ms-button_started;
   if(button_epoch!=edge.epoch)continue;
   if(!hold_sent&&elapsed>=2000){hold_sent=1;
    if(!qring_button_produce(1,0x12,0,0,button_epoch,button_started))pwn_owned_board_faults|=PWN_BOARD_INPUT_REJECTED;}
   if(!hold_sent&&elapsed>=20&&elapsed<1750&&
      !qring_button_produce(0,0x11,0,0,button_epoch,button_started))pwn_owned_board_faults|=PWN_BOARD_INPUT_REJECTED;
  }
 }
 if(button_down&&button_epoch!=runtime_current_epoch())button_down=0;
 uint32_t held_now=now_ms;
 if(button_down){uint32_t source_now;if(!pwn_owned_edge_clock_ms(&source_now)){button_down=0;pwn_owned_board_faults|=PWN_BOARD_EDGE_CLOCK_MISSING;}else held_now=source_now;}
 /* The IRQ may have captured DOWN during the earlier peripheral work. */
 if(button_down&&!hold_sent&&GPIO_ReadInputDataBit(gpio_mask)&&(int32_t)(held_now-button_started)>=2000){
  hold_sent=1;
  if(!qring_button_produce(1,0x12,0,0,button_epoch,button_started))pwn_owned_board_faults|=PWN_BOARD_INPUT_REJECTED;
 }
}
static uint8_t glyph(char c){
 static const uint8_t digits[10]={0x3f,6,0x5b,0x4f,0x66,0x6d,0x7d,7,0x7f,0x6f};
 return c>='0'&&c<='9'?digits[(unsigned)(c-'0')]:0;
}
static void show(const char text[5]){
 uint8_t frame[16]={3,0,0,0,0,0,0,0x32,3,21};
 for(unsigned i=0;i<5;i++)frame[i+2]=glyph(text[i]);runtime_display(frame,16);
}
void runtime_stock_single(unsigned cause){
 if(!pwn_owned_app_context()){pwn_owned_board_faults|=PWN_BOARD_BAD_CONTEXT;return;}
 if(pwn_owned_update_busy()){pwn_owned_board_faults|=PWN_BOARD_UPDATE_BUSY;return;}
 if(cause!=0x0f&&cause!=0x11)return;
 char text[5];if(!pwn_owned_wall_clock(text)){pwn_owned_board_faults|=PWN_BOARD_TIME_MISSING;return;}show(text);
}
void runtime_stock_hold(unsigned cause,short first,short second){
 (void)first;(void)second;
 if(!pwn_owned_app_context()){pwn_owned_board_faults|=PWN_BOARD_BAD_CONTEXT;return;}
 if(pwn_owned_update_busy()){pwn_owned_board_faults|=PWN_BOARD_UPDATE_BUSY;return;}
 if(cause!=0x12)return;
 uint8_t percent,charging;if(!pwn_owned_battery_status(&percent,&charging)||percent>100||charging>1){pwn_owned_board_faults|=PWN_BOARD_BATTERY_MISSING;return;}
 /* Exact floor(percent/10) for the already-validated0..100 range, no new division import. */
 unsigned tens=((unsigned)percent*205u)>>11,ones=percent-10*tens;
 char text[5]={' ',percent==100?'1':' ',percent>=10?(char)('0'+(tens==10?0:tens)):' ',(char)('0'+ones),' '};show(text);
}
uint32_t runtime_stock_uart(uint8_t conn,uint8_t service,uint16_t attr,uint32_t type,uint16_t size,uint8_t *p,runtime_post_cb *post){
 (void)service;(void)post;
 if(!pwn_owned_app_context()||conn!=runtime_connection()||runtime_link()!=2)return APP_RESULT_APP_ERR;
 if(attr!=2||type>1||!p||size!=16)return APP_RESULT_INVALID_VALUE_SIZE;
 unsigned sum=0;for(unsigned i=0;i<15;i++)sum+=p[i];if((uint8_t)sum!=p[15])return APP_RESULT_VALUE_NOT_ALLOWED;
 /* Read-only battery request. There is no owner-independent mutation fallback. */
 if(p[0]!=3)return APP_RESULT_ATTR_NOT_FOUND;
 for(unsigned i=1;i<15;i++)if(p[i])return APP_RESULT_VALUE_NOT_ALLOWED;
 uint8_t reply[16];
 if(battery_packet(reply)){runtime_notify(reply);return APP_RESULT_SUCCESS;}
 /* Accept an actual in-progress read, not a fabricated battery value. Its
  * response is deferred until fresh data exists on this same source link. */
 if(!pwn_owned_link_snapshot(conn,&battery_request))return APP_RESULT_APP_ERR;
 battery_pending=1;return APP_RESULT_SUCCESS;
}

/* Actual current board ADC/I2C facts are pinned in board-review/battery-closure. */
static uint8_t adc_checked,adc_mode,adc_waiting,adc_samples,battery_valid,adc_restart;
static uint8_t battery_percent;
static uint32_t adc_started,adc_next,adc_sum,adc_min,adc_max,battery_at,battery_mv;
struct pmic_sample {unsigned result,raw;};
static const struct pmic_sample pmic_unknown={8,256};
static struct pmic_sample status08={8,256},control01={8,256};
static uint32_t charger_last;
static uint8_t charger_sampled;

static uint8_t charger_bus_inhibited;
struct led_step {uint16_t reg;uint8_t mode1,mode2;};
#include "bench_led_recipe.h"
#include "pulse_led_recipe.h"
static uint8_t led_output,led_fault,led_known_off,led_pattern,led_override,led_conn;
static uint32_t led_started,led_override_at,led_epoch,led_half_ms;
static void led_set(unsigned mode);
#if PWNRING_BENCH_UART_INPUT
static uint8_t led_manual;
static uint32_t led_manual_at;
#endif

extern uint32_t I2C_TimeOut;

#if PWNRING_BENCH_UART_INPUT
extern uint32_t pwn_i2c_abort_word;
extern uint8_t pwn_i2c_abort_phase;
#endif

static int charger_context_ok(void){
 uint32_t mask=runtime_irq_lock();runtime_irq_unlock(mask);
 return !mask&&initialized&&pwn_owned_app_context()&&!pwn_owned_update_busy();
}

static int charger_bus_idle(void){
 for(unsigned budget=0;budget<4096;budget++){
  if(I2C_GetFlagState(I2C0,I2C_FLAG_TFE)==SET&&I2C_GetFlagState(I2C0,I2C_FLAG_MST_ACTIVITY)!=SET)return 1;
 }
 return 0;
}

static struct pmic_sample charger_sample_at(uint8_t address,uint8_t reg){
 if(!charger_context_ok()||!charger_bus_idle())return pmic_unknown;
 I2C_SetSlaveAddress(I2C0,address);
 uint8_t value;
 unsigned result=(unsigned)I2C_RepeatRead(I2C0,&reg,1,&value,1);
 return (struct pmic_sample){result<=7u?result:8u,result==(unsigned)I2C_Success?value:256u};
}

static void charger_controller_init(uint32_t hz){
 I2C_InitTypeDef i2c;
 I2C_Cmd(I2C0,DISABLE);
 I2C_StructInit(&i2c);i2c.I2C_Clock=40000000;i2c.I2C_ClockSpeed=hz;
 i2c.I2C_DeviveMode=I2C_DeviveMode_Master;i2c.I2C_AddressMode=I2C_AddressMode_7BIT;i2c.I2C_Ack=I2C_Ack_Enable;
 I2C_Init(I2C0,&i2c);
 /* Match the RT11C_V1.0 stock master SDA timing before enabling I2C0. */
 I2C0->IC_SDA_HOLD=8u;
 I2C_SetSlaveAddress(I2C0,7);I2C_Cmd(I2C0,ENABLE);NVIC_ClearPendingIRQ(I2C0_IRQn);
}

#if PWNRING_BENCH_UART_INPUT
void pwn_owned_charger_before_stack_probe(void)
{
 if(!charger_context_ok() || !charger_bus_idle() || I2C0->IC_ENABLE != 1u ||
    I2C0->IC_CON != 0x65u || I2C0->IC_TAR != 7u)
  return;

 const struct pmic_sample pmic = charger_sample_at(0x07,0x08);
 const unsigned abort_word = pwn_i2c_abort_word;
 const struct pmic_sample control = charger_sample_at(0x44,0x00);
 if(charger_context_ok() && charger_bus_idle())
  I2C_SetSlaveAddress(I2C0,7);
 charger_bus_inhibited = I2C0->IC_TAR != 7u || !charger_bus_idle();
 DBG_DIRECT("PWNPHASE21 early=%x raw=%x",pmic.result,pmic.raw);
 DBG_DIRECT("PWNPHASE21 control=%x raw=%x",control.result,control.raw);
 DBG_DIRECT("PWNPHASE21 abort=%x inhibited=%x",abort_word,(unsigned)charger_bus_inhibited);
}

#endif

enum charge_policy_state { CHARGE_WAIT_INPUT, CHARGE_WAIT_RESET, CHARGE_READY, CHARGE_ACTIVE, CHARGE_FAULT };
static enum charge_policy_state charge_policy_state;
static uint32_t charge_config_at;

int pwn_owned_charger_read(uint8_t reg,uint8_t *value){
 if(!value)return 0;
 struct pmic_sample sample=charger_sample_at(7,reg);
 if(sample.result!=(unsigned)I2C_Success)return 0;
 *value=(uint8_t)sample.raw;return 1;
}
int pwn_owned_charger_write(uint8_t reg,uint8_t value){
 if(charge_policy_state==CHARGE_FAULT||!charger_context_ok()||!charger_bus_idle())return 0;
 uint8_t bytes[2]={reg,value};I2C_SetSlaveAddress(I2C0,7);
 /* A failed submission may already have reached the controller. */
 if(I2C_MasterWrite(I2C0,bytes,2)!=I2C_Success){charge_policy_state=CHARGE_FAULT;return 0;}
 return 1;
}

static void charger_policy_observe(uint32_t now_ms,struct pmic_sample sample){
 if(charge_policy_state==CHARGE_FAULT)return;
 if(sample.result!=(unsigned)I2C_Success){
  if(charge_policy_state!=CHARGE_WAIT_INPUT){DBG_DIRECT("PWNCHG16 status read fail %x",sample.result);charge_policy_state=CHARGE_FAULT;}
  return;
 }
 if(!(sample.raw&2u)){
  if(charge_policy_state==CHARGE_ACTIVE)
   charge_policy_state=pwn_owned_charger_power_lost()?CHARGE_READY:CHARGE_FAULT;
  return;
 }
 if(charge_policy_state==CHARGE_ACTIVE)return;

 uint8_t id=0xff,status=0xff,value=0;
 if(charge_policy_state==CHARGE_WAIT_INPUT){
  /* 0x0a fingerprint is diagnostic only: that OTP register NO-ACKed on this part variant,
     and latching CHARGE_FAULT on its failure killed charging on every boot (FW23 proof: no guard charged). */
  int guard=pwn_owned_charger_read(0x0a,&id);
  DBG_DIRECT("PWNCHG16 guard0a ok=%x id=%x",(unsigned)guard,(unsigned)id);
  if(!pwn_owned_charger_read(8,&status)){DBG_DIRECT("PWNCHG16 status8 read fail");goto failed;}
  if(!(status&2u))return;
  if(!pwn_owned_charger_read(2,&value)||!pwn_owned_charger_write(2,(uint8_t)(value|0x80u))){DBG_DIRECT("PWNCHG16 arm reg2 fail");goto failed;}
  charge_config_at=runtime_ticks()+100u;
  charge_policy_state=CHARGE_WAIT_RESET;
  return;
 }
 if(charge_policy_state==CHARGE_WAIT_RESET&&(int32_t)(now_ms-charge_config_at)<0)return;
 if(!pwn_owned_charger_configure()){DBG_DIRECT("PWNCHG16 configure fail");goto failed;}
 if(!pwn_owned_charger_read(8,&status))goto failed;
 if(!(status&2u)){charge_policy_state=CHARGE_READY;return;}
 if(!pwn_owned_charger_activate()){DBG_DIRECT("PWNCHG16 activate fail");goto failed;}
 if(!pwn_owned_charger_read(1,&value)||value&8u){DBG_DIRECT("PWNCHG16 activate unconfirmed ctl=%x",(unsigned)value);goto failed;}
 charge_policy_state=CHARGE_ACTIVE;
 DBG_DIRECT("PWNCHG16 ACTIVE status=%x ctl=%x",status,value);
 return;
failed:
 charge_policy_state=CHARGE_FAULT;
}

/* Public readable registers; telemetry remains available even if charge configuration fails. */
static void charger_poll(uint32_t now_ms){
 if(charger_bus_inhibited)return;
 if(charger_sampled&&(uint32_t)(now_ms-charger_last)<1000u)return;
#if PWNRING_BENCH_UART_INPUT
 const int first = !charger_sampled;
#endif
 charger_sampled=1;charger_last=now_ms;
 status08=charger_sample_at(0x07,0x08);
#if PWNRING_BENCH_UART_INPUT
 if(first) {
  DBG_DIRECT("PWNPHASE21 late=%x raw=%x",status08.result,status08.raw);
  if(status08.result < 8u)
   DBG_DIRECT("PWNABRT17 first phase=%x bits=%x",(unsigned)pwn_i2c_abort_phase,(unsigned)pwn_i2c_abort_word);
 }
#endif
 control01=status08.result==(unsigned)I2C_Success?charger_sample_at(0x07,0x01):pmic_unknown;
 charger_policy_observe(now_ms,status08);
}


static int charger_status_fresh(uint32_t now_ms){
 return charger_sampled&&(uint32_t)(now_ms-charger_last)<=1500u&&status08.result==(unsigned)I2C_Success;
}

#if PWNRING_BENCH_UART_INPUT
static int bench_led_start(uint32_t now_ms){
 if(led_fault||led_manual||!charger_status_fresh(now_ms)||(status08.raw&2u))return 0;
 led_manual_at=now_ms;led_manual=1;return 1;
}
#endif

int pwn_owned_led_request(uint8_t conn,uint8_t mode,uint8_t speed){
 if(mode>7u||speed>1u||!charger_context_ok()||!orbit_runtime_owner(conn))return 0;
 if(!mode){led_override=0;return 1;}
 const uint32_t now=runtime_ticks();
 /* Bench scenario: charger IC may sleep/NACK on DPS-only power (no VBUS). Allow LED when it NACKs. */
 if(led_fault)return 0;
 if(status08.result!=(unsigned)I2C_ABRT_7B_ADDR_NOACK){
  if(!charger_status_fresh(now)||(status08.raw&2u))return 0;
 }
 led_conn=conn;led_epoch=runtime_current_epoch();led_override_at=now;
 led_half_ms=speed?1000u:500u;led_override=mode;return 1;
}

static int led_write(uint8_t reg,uint8_t value){
 if(!charger_context_ok()||!charger_bus_idle()||I2C0->IC_TAR!=0x44u)return 0;
 uint8_t bytes[2]={reg,value};
 return I2C_MasterWrite(I2C0,bytes,2)==I2C_Success;
}

static int led_off(void){
 /* Stock12 OFF leaf 0x834cd4. */
 if(!charger_context_ok()||!charger_bus_idle())return 0;
 I2C_SetSlaveAddress(I2C0,0x44);
 int ok=led_write(0x6a,0);
 ok=led_write(0x2a,0)&&ok;
 ok=led_write(0x2b,0)&&ok;
 ok=led_write(0x16,0)&&ok;
 return led_write(1,1)&&ok;
}

static int led_restore_bus(void){
 if(charger_context_ok()&&charger_bus_idle())I2C_SetSlaveAddress(I2C0,7);
 if(I2C0->IC_TAR==7u&&charger_bus_idle())return 1;
 charger_bus_inhibited=1;return 0;
}

static int led_force_off(void){
 const int off=led_off(),restored=led_restore_bus();
 if(off&&restored){led_output=0;led_known_off=1;return 1;}
 led_known_off=0;led_fault=1;return 0;
}

static int led_run_steps(const struct led_step *steps,unsigned count,unsigned green){
 for(unsigned i=0;i<count;++i){
  const struct led_step *step=&steps[i];
  if(step->reg==0x100u)platform_delay_ms(step->mode1);
  else if(!led_write((uint8_t)step->reg,green?step->mode1:step->mode2))return 0;
 }
 return 1;
}

static int led_run_recipe(unsigned mode){
 if(mode==3u)return led_run_steps(pulse_led_recipe,sizeof(pulse_led_recipe)/sizeof(*pulse_led_recipe),1);
 if(mode==4u)return led_run_steps(pulse_led_late,sizeof(pulse_led_late)/sizeof(*pulse_led_late),1);
 return led_run_steps(led_recipe,sizeof(led_recipe)/sizeof(*led_recipe),mode==1u);
}

static void led_set(unsigned mode){
 if(!mode){if(!led_known_off)(void)led_force_off();return;}
 if(mode==led_output||led_fault)return;
 if(mode==4u&&led_output!=3u)mode=3u;
 const int continue_pulse=mode==4u&&led_output==3u;
 if((mode>=3u||led_output>=3u)&&!continue_pulse&&!led_known_off&&!led_force_off())return;
 int ok=0;
 {
  const struct pmic_sample id=charger_sample_at(0x44,0);
  const int identified=id.result==(unsigned)I2C_Success&&id.raw==0x27u;
  if(identified){led_known_off=0;ok=led_run_recipe(mode);}
  if(!ok&&(identified||led_output||!led_known_off)){
   const unsigned cleaned=(unsigned)led_force_off();
   DBG_DIRECT("PWNLED24 cleanup ok=%x",cleaned);
  }
 }
 if(ok){
  ok=led_restore_bus();
  if(!ok&&mode>=3u)(void)led_force_off();
 }
 else (void)led_restore_bus();
 if(ok){led_output=(uint8_t)mode;led_known_off=0;}
 else led_fault=1;
 DBG_DIRECT("PWNLED24 mode=%x ok=%x",mode,(unsigned)ok);
}

int pwn_owned_board_prepare_update(void){
 if(!initialized||!pwn_owned_app_context()||pwn_owned_update_busy())return 0;
 led_override=0;return led_force_off();
}

static unsigned led_requested_mode(uint32_t now_ms){
 const int fresh=charger_status_fresh(now_ms);
 const int present=fresh&&(status08.raw&2u);
 if(led_override){
  const uint32_t elapsed=now_ms-led_override_at;
  const int charger_nack=(status08.result==(unsigned)I2C_ABRT_7B_ADDR_NOACK);
  if((fresh||charger_nack)&&!present&&elapsed<5000u&&led_epoch==runtime_current_epoch()&&orbit_runtime_owner(led_conn)){
   if(led_override==1u)return 2u;
   if(led_override==2u)return 1u;
   const uint32_t step=elapsed/led_half_ms;
   const int odd=step&1u;
   if(led_override==5u)return odd?1u:2u;
   if(led_override>=6u){
    if(led_override==6u&&odd)return 0;
    if(led_override==7u&&step%3u!=2u)return step%3u?1u:2u;
    return elapsed%led_half_ms<led_half_ms/2u?3u:4u;
   }
   return odd?0u:led_override==3u?2u:1u;
  }
  led_override=0;
 }
#if PWNRING_BENCH_UART_INPUT
 if(led_manual){
  uint32_t elapsed=now_ms-led_manual_at;
  if(fresh&&!present&&elapsed<4000u)return elapsed>=2000u?1u:(elapsed%1000u<500u?2u:0u);
  led_manual=0;
 }
#endif
 const unsigned phase=(status08.raw>>3)&3u;
 unsigned pattern=0;
 if(present&&control01.result==(unsigned)I2C_Success&&!(control01.raw&8u)){
  if(phase==1u||phase==2u)pattern=2;
  else if(phase==3u&&battery_valid&&battery_percent==100u&&(uint32_t)(now_ms-battery_at)<=2000u)pattern=1;
 }
 if(pattern!=led_pattern){led_pattern=(uint8_t)pattern;led_started=now_ms;}
 const uint32_t elapsed=now_ms-led_started;
 if(pattern==2u)return elapsed%1000u<500u?2u:0u;
 return pattern==1u&&elapsed<2000u?1u:0u;
}

static void charger_led_poll(uint32_t now_ms){
 led_set(led_requested_mode(now_ms));
}

static uint8_t percentage(uint32_t mv){
 static const uint16_t curve[12]={4080,3986,3877,3858,3823,3798,3765,3731,3701,3581,3150,0};
 if(mv>=curve[0])return 100;
 for(unsigned i=1;i<11;i++)if(mv>=curve[i])return (uint8_t)(100-i*10+(mv-curve[i])*10/(curve[i-1]-curve[i]));
 return 0;
}
static void battery_init(void){
 ADC_InitTypeDef adc;
 Pad_Config(23,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_NONE,PAD_OUT_DISABLE,PAD_OUT_LOW);Pinmux_Config(23,IDLE_MODE);
 ADC_DeInit(ADC);RCC_PeriphClockCmd(APBPeriph_ADC,APBPeriph_ADC_CLOCK,ENABLE);
 ADC_StructInit(&adc);adc.ADC_SampleTime=14;
 for(unsigned i=0;i<16;i++)adc.ADC_SchIndex[i]=EXT_SINGLE_ENDED(3);
 adc.ADC_Bitmap=0xffff;ADC_Init(ADC,&adc);ADC_INTConfig(ADC,ADC_INT_ONE_SHOT_DONE,ENABLE);NVIC_ClearPendingIRQ(ADC_IRQn);
 Pinmux_Config(20,I2C0_CLK);Pinmux_Config(21,I2C0_DAT);
 Pad_Config(20,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_UP,PAD_OUT_DISABLE,PAD_OUT_HIGH);
 Pad_Config(21,PAD_PINMUX_MODE,PAD_IS_PWRON,PAD_PULL_UP,PAD_OUT_DISABLE,PAD_OUT_HIGH);
 Pad_PullConfigValue(20,PAD_STRONG_PULL);Pad_PullConfigValue(21,PAD_STRONG_PULL);
 RCC_I2CClkDivConfig(I2C0,I2C_CLOCK_DIV_1);
 RCC_PeriphClockCmd(APBPeriph_I2C0,APBPeriph_I2C0_CLOCK,ENABLE);
 charger_controller_init(300000u);
 /* This source-owned app has one I2C0 consumer. Every driver poll is finite. */
 I2C_TimeOut=4096;
}
static void battery_fail(uint32_t now_ms){
 ADC_Cmd(ADC,ADC_ONE_SHOT_MODE,DISABLE);ADC_ClearINTPendingBit(ADC,ADC_INT_ONE_SHOT_DONE);
 adc_waiting=adc_samples=battery_valid=0;adc_next=now_ms+1000;pwn_owned_board_faults|=PWN_BOARD_BATTERY_MISSING;
}
static void battery_quiesce(void){
 if(adc_waiting){ADC_Cmd(ADC,ADC_ONE_SHOT_MODE,DISABLE);ADC_ClearINTPendingBit(ADC,ADC_INT_ONE_SHOT_DONE);}
 adc_waiting=adc_samples=battery_valid=0;adc_restart=1;
 charger_sampled=0;status08=control01=pmic_unknown;
}
static void battery_poll(uint32_t now_ms){
 charger_poll(now_ms);
 if(adc_restart){adc_next=now_ms;adc_restart=0;}
 if(!adc_checked){adc_checked=1;adc_mode=(uint8_t)pwn_owned_adc_calibration_init();adc_next=now_ms;}
 if(!adc_mode){pwn_owned_board_faults|=PWN_BOARD_BATTERY_MISSING;return;}
 if(!adc_waiting){
  if((int32_t)(now_ms-adc_next)<0)return;
  if(!adc_samples){
   adc_sum=adc_max=0;adc_min=~0u;
  }
  ADC_BypassCmd(3,ENABLE);ADC_ClearINTPendingBit(ADC,ADC_INT_ONE_SHOT_DONE);
  ADC_Cmd(ADC,ADC_ONE_SHOT_MODE,ENABLE);adc_started=now_ms;adc_waiting=1;return;
 }
 if(ADC_GetINTStatus(ADC,ADC_INT_ONE_SHOT_DONE)!=SET){if((uint32_t)(now_ms-adc_started)>=250)battery_fail(now_ms);return;}
 uint16_t raw=ADC_ReadRawData(ADC,0);uint32_t mv;
 ADC_Cmd(ADC,ADC_ONE_SHOT_MODE,DISABLE);ADC_ClearINTPendingBit(ADC,ADC_INT_ONE_SHOT_DONE);adc_waiting=0;
 if(!pwn_owned_adc_voltage_mv(raw,&mv)){
  battery_fail(now_ms);return;}
 adc_sum+=mv;if(mv<adc_min)adc_min=mv;if(mv>adc_max)adc_max=mv;
 if(++adc_samples==10){battery_mv=(adc_sum-adc_min-adc_max)>>3;battery_percent=percentage(battery_mv);battery_valid=1;battery_at=now_ms;adc_samples=0;adc_next=now_ms+1000;}
}
int pwn_owned_battery_percent(uint8_t *percent){
 if(!percent||!pwn_owned_app_context()||pwn_owned_update_busy()||!battery_valid||battery_percent>100)return 0;
 if((uint32_t)(runtime_ticks()-battery_at)>2000)return 0;
 *percent=battery_percent;return 1;
}
int pwn_owned_battery_voltage_mv(uint16_t *millivolts){
 if(!millivolts||!pwn_owned_app_context()||pwn_owned_update_busy()||!battery_valid||battery_percent>100||
    !adc_checked||adc_mode!=PWN_ADC_FACTORY||battery_mv<2400u||battery_mv>4500u||pwn_owned_adc_mode()!=PWN_ADC_FACTORY)return 0;
 if((uint32_t)(runtime_ticks()-battery_at)>2000u)return 0;
 *millivolts=(uint16_t)battery_mv;return 1;
}
#if PWNRING_BENCH_UART_INPUT
static void battery_live_report(uint32_t now_ms){
 static uint32_t last;
 static uint8_t sent;
 if(sent && (uint32_t)(now_ms-last)<1000u)return;
 sent=1;last=now_ms;
 uint16_t mv=0;uint8_t percent=255;
 (void)pwn_owned_battery_voltage_mv(&mv);
 (void)pwn_owned_battery_percent(&percent);
 DBG_DIRECT("PWNCHG15 at=%x adc=%x",(unsigned)now_ms,(unsigned)adc_mode);
 DBG_DIRECT("PWNCHG15 pct=%x mv=%x",(unsigned)percent,(unsigned)mv);
 DBG_DIRECT("PWNCHG15 status08=%x sdk=%x",status08.raw,status08.result);
 DBG_DIRECT("PWNCHG15 control01=%x sdk=%x",control01.raw,control01.result);
}
#endif
int pwn_owned_battery_status(uint8_t *percent,uint8_t *charging){
 /* The legacy packet cannot express unknown charging. BAS and voltage are separate. */
 if(!charging||!charger_sampled||(uint32_t)(runtime_ticks()-charger_last)>2000u||
    status08.result!=(unsigned)I2C_Success||control01.result!=(unsigned)I2C_Success||
    !pwn_owned_battery_percent(percent))return 0;
 const unsigned mode=(status08.raw>>3)&3u;
 *charging=(status08.raw&2u)&&!(control01.raw&8u)&&(mode==1u||mode==2u);
 return 1;
}

static int battery_packet(uint8_t packet[16]){
 uint8_t percent,charging;if(!pwn_owned_battery_status(&percent,&charging))return 0;
 for(unsigned i=0;i<16;i++)packet[i]=0;
 packet[0]=3;packet[1]=percent;packet[2]=charging;packet[15]=(uint8_t)(3+percent+charging);return 1;
}
