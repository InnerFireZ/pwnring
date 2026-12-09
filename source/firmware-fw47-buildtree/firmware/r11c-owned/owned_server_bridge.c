/* Only this SDK aggregate boundary uses GCC's small-enum ABI. */
#include "profile_server.h"
#include <stddef.h>
#include "trace.h"
_Static_assert(sizeof(T_WRITE_TYPE)==1&&sizeof(T_APP_RESULT)==2,"SDK small-enum callback ABI");
_Static_assert(sizeof(T_SERVER_CB_TYPE)==1&&sizeof(T_SERVER_RESULT)==1,"SDK registration enum widths");
_Static_assert(sizeof(T_SERVER_CB_DATA)==8&&sizeof(T_SEND_DATA_RESULT)==8,"SDK registration union ABI");
_Static_assert(sizeof(T_SERVER_APP_CB_DATA)==10&&offsetof(T_SERVER_APP_CB_DATA,event_data)==2&&
               _Alignof(T_SERVER_APP_CB_DATA)==2,"SDK GCC registration callback layout");
int pwn_owned_app_context(void);
void pwn_owned_registration_complete(int success);
void pwn_owned_hid_send_complete(unsigned conn,unsigned service,unsigned index,unsigned cause);
static T_APP_RESULT server_callback(T_SERVER_ID service,void *data){
 int context=pwn_owned_app_context();
 DBG_DIRECT("PWNDIAG06 SERVER callback service=%x context=%x data=%x",(unsigned)service,(unsigned)context,(unsigned)(uintptr_t)data);
 if(!context||!data){DBG_DIRECT("PWNDIAG06 SERVER callback reject");return APP_RESULT_APP_ERR;}
 if(service==SERVICE_PROFILE_GENERAL_ID){
  const T_SERVER_APP_CB_DATA *event=data;
  DBG_DIRECT("PWNDIAG06 SERVER event=%x",(unsigned)event->eventId);
  if(event->eventId==PROFILE_EVT_SRV_REG_COMPLETE){
   DBG_DIRECT("PWNDIAG06 SERVER registration result=%x",(unsigned)event->event_data.service_reg_result);
   pwn_owned_registration_complete(event->event_data.service_reg_result==GATT_SERVER_SUCCESS);}
  else if(event->eventId==PROFILE_EVT_SEND_DATA_COMPLETE){
   const T_SEND_DATA_RESULT *result=&event->event_data.send_data_result;
   pwn_owned_hid_send_complete(result->conn_id,result->service_id,result->attrib_idx,result->cause);
  }
 }
 return APP_RESULT_SUCCESS;
}
void pwn_owned_register_server_callback(void){server_register_app_cb(server_callback);}
