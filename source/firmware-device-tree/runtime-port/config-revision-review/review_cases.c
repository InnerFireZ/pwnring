#include "config_revision.h"
#include <assert.h>
#include <stdio.h>
static unsigned checks,mask,pending,delivered;
static struct pwn_cfg_revision *interrupt_state;
#define C(x) do{checks++;assert(x);}while(0)
uint32_t pwn_cfg_test_irq_save(void){uint32_t prior=mask;mask=1;return prior;}
void pwn_cfg_test_irq_restore(uint32_t prior){
    assert(mask==1);mask=prior;
    if(pending&&!mask){
        struct pwn_cfg_writer private_irq_writer;
        pending=0;delivered++;
        assert(pwn_cfg_write_begin(interrupt_state,&private_irq_writer));
        assert(pwn_cfg_write_commit(interrupt_state,private_irq_writer));
    }
}
static void ordering(unsigned prior){
    for(unsigned a=0;a<4;a++)for(unsigned b=0;b<4;b++)
    for(unsigned c=0;c<4;c++)for(unsigned d=0;d<4;d++){
        if(a==b||a==c||a==d||b==c||b==d||c==d)continue;
        mask=prior;struct pwn_cfg_revision s={0};struct pwn_cfg_writer writers[4],newer;
        C(pwn_cfg_boot_init(&s));
        for(unsigned i=0;i<4;i++){
            C(pwn_cfg_write_begin(&s,&writers[i]));
            C(writers[i].future==2&&writers[i].ticket==(1u<<i)&&!writers[i].reserved);
        }
        const unsigned order[4]={a,b,c,d};
        for(unsigned i=0;i<4;i++){
            C(pwn_cfg_write_commit(&s,writers[order[i]]));
            C(!pwn_cfg_write_commit(&s,writers[order[i]]));
            C((pwn_cfg_read_begin(&s).committed!=0)==(i==3));C(mask==prior);
        }
        C(pwn_cfg_write_begin(&s,&newer)&&newer.future==3&&newer.ticket==1);
        for(unsigned i=0;i<4;i++)C(!pwn_cfg_write_commit(&s,writers[i]));
        C(!pwn_cfg_read_begin(&s).committed&&s.active==1);
        C(pwn_cfg_write_commit(&s,newer)&&pwn_cfg_read_begin(&s).committed==3);
    }
}
static void publication(void){
    mask=0;struct pwn_cfg_revision s={0};struct pwn_cfg_writer writer;
    int fields[2]={1,1};C(pwn_cfg_boot_init(&s));C(pwn_cfg_write_begin(&s,&writer));
    fields[0]=2;int early[2]={fields[0],fields[1]};uint32_t intent=writer.future;
    C(!pwn_cfg_read_begin(&s).committed);fields[1]=2;C(pwn_cfg_write_commit(&s,writer));
    struct pwn_cfg_read fresh=pwn_cfg_read_begin(&s);int snapshot[2]={fields[0],fields[1]};
    C(fresh.committed==intent&&early[1]!=snapshot[1]);
    C(pwn_cfg_read_valid(&s,fresh)&&snapshot[0]==2&&snapshot[1]==2);
}
static void validation_point(unsigned prior){
    mask=prior;pending=delivered=0;struct pwn_cfg_revision s={0};
    C(pwn_cfg_boot_init(&s));struct pwn_cfg_read before=pwn_cfg_read_begin(&s);
    interrupt_state=&s;pending=1;
    /* An IRQ runs after the protected sample, before read_valid returns. */
    C(pwn_cfg_read_valid(&s,before));
    if(!prior){C(delivered==1&&s.generation==before.committed+1);C(!pwn_cfg_read_valid(&s,before));}
    else C(delivered==0&&pending&&s.generation==before.committed);
    C(mask==prior);pending=0;
}
int main(void){
    ordering(0);ordering(1);publication();validation_point(0);validation_point(1);
    printf("PASS %u independent assertions;48completion permutations;fresh-read and validation-point witnesses\n",checks);return 0;
}
