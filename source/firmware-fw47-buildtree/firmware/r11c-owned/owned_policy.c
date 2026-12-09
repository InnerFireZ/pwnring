#include "owned_ble.h"
#include "../../analysis/r11c-1304-stock/no-display-security/security_ports.h"
#include "../../analysis/r11c-1304-stock/runtime-port/hid_runtime.h"
#include "gap.h"
#include "gap_le.h"
#include "gap_bond_le.h"
#include "gap_conn_le.h"
#include "gap_storage_le.h"
#include "owned_memory.h"
#include "trace.h"
static uint8_t configured_pairing_mode;
static uint16_t configured_requirements=1;
static uint8_t owner_bond[256];
static uint16_t owner_bond_length;
static uint8_t owner_bond_saved;
unsigned sec_hal_gap_set(unsigned parameter,unsigned size,const void *data){
 if(!pwn_owned_setup_context()||!data)return GAP_CAUSE_INVALID_STATE;
 if(parameter==0x203){uint16_t flags;if(size!=2)return GAP_CAUSE_INVALID_PARAM;pwn_copy(&flags,data,sizeof(flags));if(flags>1)return GAP_CAUSE_INVALID_PARAM;T_GAP_CAUSE result=gap_set_param(GAP_PARAM_BOND_AUTHEN_REQUIREMENTS_FLAGS,sizeof(flags),&flags);if(result==GAP_CAUSE_SUCCESS)configured_requirements=flags;return result;}
 if(size!=1||(parameter!=0x202&&parameter!=0x204&&parameter!=0x205))return GAP_CAUSE_INVALID_PARAM;
 uint8_t value=*(const uint8_t *)data;
 if((parameter==0x202&&value>1)||(parameter==0x204&&value!=3)||(parameter==0x205&&value))return GAP_CAUSE_INVALID_PARAM;
#if !F_BT_OOB_SUPPORT
 /* This build has no OOB capability/parameter; only validated disabled state needs no SDK write. */
 if(parameter==0x205)return GAP_CAUSE_SUCCESS;
#endif
 T_GAP_CAUSE result=gap_set_param((T_GAP_PARAM_TYPE)parameter,1,(void *)data);
#if F_BT_OOB_SUPPORT
 if(parameter==0x205&&result==GAP_CAUSE_INVALID_PARAM){
  uint32_t observed=0xffffffffu;T_GAP_CAUSE query=gap_get_param(GAP_PARAM_BOND_OOB_ENABLED,&observed);
  DBG_DIRECT("PWNDIAG06 OOB setter=%x getter=%x word=%x",result,query,observed);
 }
#endif
 if(!result&&parameter==0x202)configured_pairing_mode=value;return result;
}
unsigned sec_hal_bond_set(unsigned parameter,unsigned size,const void *data){
 if(!pwn_owned_setup_context()||!data)return GAP_CAUSE_INVALID_STATE;
 if(parameter==0x214){uint16_t flags;if(size!=2)return GAP_CAUSE_INVALID_PARAM;pwn_copy(&flags,data,sizeof(flags));if(flags>1)return GAP_CAUSE_INVALID_PARAM;return le_bond_set_param(GAP_PARAM_BOND_SEC_REQ_REQUIREMENT,sizeof(flags),&flags);}
 if(size!=1||(parameter!=0x212&&parameter!=0x213)||*(const uint8_t *)data)return GAP_CAUSE_INVALID_PARAM;
 return le_bond_set_param((T_LE_BOND_PARAM_TYPE)parameter,1,(void *)data);
}
int sec_hal_link_context(unsigned conn,uint8_t out[7]){
 struct pwn_owned_link source;if(!out||!pwn_owned_link_snapshot(conn,&source))return 0;
 uint8_t peer[7]={0};if(!le_get_conn_addr((uint8_t)conn,peer,peer+6)||pwn_compare(peer,source.peer,7))return 0;pwn_copy(out,peer,7);return 1;
}
int sec_hal_resolved_identity(unsigned conn,uint8_t out[7]){
 uint8_t peer[7];if(!out||!sec_hal_link_context(conn,peer))return 0;
 if(peer[6]==0||peer[6]==2){pwn_copy(out,peer,6);out[6]=0;return 1;}
 if(peer[6]==3||(peer[6]==1&&(peer[5]>>6)==3)){pwn_copy(out,peer,6);out[6]=1;return 1;}
 T_GAP_IDENT_ADDR_TYPE type=(T_GAP_IDENT_ADDR_TYPE)0xff;uint8_t resolved[6];
 if(peer[6]!=1||!le_resolve_random_address(peer,resolved,&type)||(unsigned)type>1)return 0;
 pwn_copy(out,resolved,6);out[6]=(uint8_t)type;return 1;
}
int sec_port_forget_peer(unsigned conn){
 uint8_t identity[7];if(!sec_hal_resolved_identity(conn,identity))return 0;
 return le_bond_delete_by_bd(identity,(T_GAP_REMOTE_ADDR_TYPE)identity[6])==GAP_CAUSE_SUCCESS;
}
int sec_port_backup_owner(unsigned conn){
 uint8_t identity[7];uint16_t length=le_get_dev_bond_info_len();
 if(!sec_hal_resolved_identity(conn,identity)||!length||length>sizeof(owner_bond))return 0;
 T_LE_KEY_ENTRY *entry=le_find_key_entry(identity,(T_GAP_REMOTE_ADDR_TYPE)identity[6]);
 if(!entry||!le_get_dev_bond_info(entry,owner_bond))return 0;
 owner_bond_length=length;owner_bond_saved=1;
 DBG_DIRECT("PWNDIAG41 BOND backup=1 bytes=%x",(unsigned)length);return 1;
}
int sec_port_restore_owner(void){
 if(!owner_bond_saved||!owner_bond_length)return 0;
 bool existed=false;T_LE_KEY_ENTRY *entry=le_set_dev_bond_info(owner_bond_length,owner_bond,&existed);
 DBG_DIRECT("PWNDIAG41 BOND restore=%x existed=%x bytes=%x",entry!=NULL,(unsigned)existed,(unsigned)owner_bond_length);
 if(!entry)return 0;
 pwn_fill(owner_bond,0,sizeof(owner_bond));owner_bond_length=0;owner_bond_saved=0;return 1;
}
unsigned sec_hal_get_level(unsigned conn,uint8_t *out){
 struct pwn_owned_link source;if(!out||!pwn_owned_link_snapshot(conn,&source))return GAP_CAUSE_INVALID_STATE;
 T_GAP_SEC_LEVEL level=GAP_SEC_LEVEL_NO;T_GAP_CAUSE cause=le_bond_get_sec_level((uint8_t)conn,&level);if(cause!=GAP_CAUSE_SUCCESS)return cause;
 if(level!=GAP_SEC_LEVEL_NO&&level!=GAP_SEC_LEVEL_UNAUTHEN&&level!=GAP_SEC_LEVEL_AUTHEN&&level!=GAP_SEC_LEVEL_SC_UNAUTHEN&&level!=GAP_SEC_LEVEL_SC_AUTHEN)return GAP_CAUSE_INVALID_PARAM;
 *out=(uint8_t)level;return GAP_CAUSE_SUCCESS;
}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
int sec_port_authenticate(unsigned conn){
 struct pwn_owned_link source;if(!pwn_owned_link_snapshot(conn,&source))return 0;
 T_GAP_CAUSE cause=le_bond_pair((uint8_t)conn);pwn_owned_auth_request_note(conn,source.epoch,(unsigned)cause);return cause==GAP_CAUSE_SUCCESS;
}
/* STATUS observation only. No authentication, ownership, pairing or runtime state is changed. */
void pwn_owned_auth_status_diagnostics(void){
 if(!pwn_owned_app_context())return;
 struct orbit_runtime *s=orbit_runtime_state();if(!s)return;
 unsigned conn=runtime_connection();uint32_t epoch=runtime_current_epoch(),generation=s->security.generation;
 unsigned flags=(s->security.auth_requested?1u:0u)|(s->security.auth_complete?2u:0u)|(s->security.owner_valid?4u:0u);
 unsigned cause=GAP_CAUSE_INVALID_STATE,level=UINT32_MAX,raw_match=0,owner_match=0;
 struct pwn_owned_link link;
 if(s->connection_valid&&s->epoch==epoch&&conn<255&&s->security.conn==conn&&pwn_owned_link_snapshot(conn,&link)){
  flags|=8u;T_GAP_SEC_LEVEL observed=GAP_SEC_LEVEL_NO;
  cause=(unsigned)le_bond_get_sec_level((uint8_t)conn,&observed);flags|=16u;
  if(cause==GAP_CAUSE_SUCCESS)level=(unsigned)observed;
  uint8_t raw[7],id[7];
  raw_match=s->security.link_valid&&sec_port_link_context(conn,raw)&&!pwn_compare(raw,s->security.link_context,7);
  owner_match=s->security.owner_valid&&sec_port_identity(conn,id)&&!pwn_compare(id,s->security.owner,7);
  if(epoch==runtime_current_epoch()&&s->epoch==epoch&&generation==s->security.generation&&s->connection_valid&&s->security.conn==conn&&runtime_connection()==conn&&pwn_owned_link_snapshot(conn,&link))flags|=32u;
 }
 pwn_owned_auth_status_note(conn,epoch,cause,level,raw_match,owner_match,generation,flags);
}
#else
int sec_port_authenticate(unsigned conn){struct pwn_owned_link source;return pwn_owned_link_snapshot(conn,&source)&&le_bond_pair((uint8_t)conn)==GAP_CAUSE_SUCCESS;}
#endif
unsigned sec_hal_pair_reply(unsigned conn,unsigned event,unsigned cause){
 struct pwn_owned_link source;if(!pwn_owned_link_snapshot(conn,&source))return GAP_CAUSE_INVALID_STATE;
 /* Only the retained policy's event10+cause1 can accept; other UI methods reject. */
 T_GAP_CFM_CAUSE reply=event==10&&cause==1?GAP_CFM_CAUSE_ACCEPT:GAP_CFM_CAUSE_REJECT;
 switch(event){
 case 6:return le_bond_passkey_display_confirm((uint8_t)conn,reply);
 case 7:return le_bond_passkey_input_confirm((uint8_t)conn,0,GAP_CFM_CAUSE_REJECT);
 case 8:
#if F_BT_LE_SMP_OOB_SUPPORT
  return le_bond_oob_input_confirm((uint8_t)conn,GAP_CFM_CAUSE_REJECT);
#else
  return GAP_CAUSE_INVALID_PARAM;
#endif
 case 9:
#if F_BT_LE_4_2_SC_SUPPORT
  return le_bond_user_confirm((uint8_t)conn,GAP_CFM_CAUSE_REJECT);
#else
  return GAP_CAUSE_INVALID_PARAM;
#endif
 case 10:return le_bond_just_work_confirm((uint8_t)conn,reply);
 default:return GAP_CAUSE_INVALID_PARAM;
 }
}
#if PWNRING_FAILURE_SITE_DIAGNOSTIC
static void pair_note(unsigned step,uint32_t token,unsigned value){
 if(pwn_owned_app_context())DBG_DIRECT("PWNDIAG08 PAIR step=%x token=%x value=%x",step,token,value);
}
static void pair_read_failure(uint32_t token,unsigned phase,unsigned parameter,unsigned cause,unsigned value,unsigned expected){
 if(pwn_owned_app_context())DBG_DIRECT("PWNDIAG08 PAIR read token=%x phase=%x param=%x cause=%x value=%x expect=%x",token,phase,parameter,cause,value,expected);
}
#else
#define pair_note(step,token,value) ((void)0)
#define pair_read_failure(token,phase,parameter,cause,value,expected) ((void)0)
#endif
static int policy_readback(unsigned phase,uint32_t token){
 (void)phase;(void)token;pair_note(1,token,phase);
 const T_GAP_PARAM_TYPE gap_params[]={GAP_PARAM_BOND_PAIRING_MODE,GAP_PARAM_BOND_AUTHEN_REQUIREMENTS_FLAGS,GAP_PARAM_BOND_IO_CAPABILITIES,
#if F_BT_OOB_SUPPORT
  GAP_PARAM_BOND_OOB_ENABLED,
#endif
 };
 const uint8_t expected[]={0,1,3,
#if F_BT_OOB_SUPPORT
  0,
#endif
 };
 for(unsigned i=0;i<sizeof(expected);i++){
  if(gap_params[i]==GAP_PARAM_BOND_AUTHEN_REQUIREMENTS_FLAGS){
   uint16_t flags=0;T_GAP_CAUSE cause=gap_get_param(gap_params[i],&flags);
   if(cause!=GAP_CAUSE_SUCCESS||flags!=configured_requirements){pair_read_failure(token,phase,gap_params[i],cause,flags,configured_requirements);return 0;}continue;
  }
  uint8_t value=0xff;T_GAP_CAUSE cause=gap_get_param(gap_params[i],&value);
  if(cause!=GAP_CAUSE_SUCCESS){pair_read_failure(token,phase,gap_params[i],cause,value,i==0?configured_pairing_mode:expected[i]);return 0;}
  if(i==0){if(value!=configured_pairing_mode){pair_read_failure(token,phase,gap_params[i],cause,value,configured_pairing_mode);return 0;}}
  else if(value!=expected[i]){pair_read_failure(token,phase,gap_params[i],cause,value,expected[i]);return 0;}
 }
 const T_LE_BOND_PARAM_TYPE bond_params[]={GAP_PARAM_BOND_FIXED_PASSKEY_ENABLE,GAP_PARAM_BOND_SEC_REQ_ENABLE,GAP_PARAM_BOND_SEC_REQ_REQUIREMENT};
 for(unsigned i=0;i<3;i++){
  if(bond_params[i]==GAP_PARAM_BOND_SEC_REQ_REQUIREMENT){
   uint16_t flags=0;T_GAP_CAUSE cause=le_bond_get_param(bond_params[i],&flags);
   if(cause!=GAP_CAUSE_SUCCESS||flags!=configured_requirements){pair_read_failure(token,phase,bond_params[i],cause,flags,configured_requirements);return 0;}continue;
  }
  uint8_t value=0xff;T_GAP_CAUSE cause=le_bond_get_param(bond_params[i],&value);
  if(cause!=GAP_CAUSE_SUCCESS||value!=(i==2?1:0)){pair_read_failure(token,phase,bond_params[i],cause,value,i==2?1:0);return 0;}
 }
 pair_note(2,token,phase);return 1;
}
enum pair_result sec_port_apply_pairable(uint32_t token){
 if(!pwn_owned_stack_ready()){pair_note(3,token,1);return PAIR_FAILED;}
 if(!token){pair_note(3,token,2);return PAIR_FAILED;}
 if(!policy_readback(1,token)){pair_note(12,token,1);return PAIR_FAILED;}
 uint32_t epoch=runtime_current_epoch();
 /* gap.h documents synchronous Operation success, with no async completion event. */
 pair_note(4,token,epoch);T_GAP_CAUSE cause=gap_set_pairable_mode();pair_note(5,token,cause);
 if(cause==GAP_CAUSE_SUCCESS){
  if(epoch==runtime_current_epoch()){
   if(policy_readback(2,token)){pair_note(7,token,epoch);return PAIR_APPLIED;}
  }else pair_note(6,token,epoch);
 }
 uint8_t closed=0;pair_note(8,token,0);cause=gap_set_param(GAP_PARAM_BOND_PAIRING_MODE,1,&closed);pair_note(9,token,cause);
 pair_note(10,token,epoch);cause=gap_set_pairable_mode();pair_note(11,token,cause);pair_note(12,token,0);return PAIR_FAILED;
}
