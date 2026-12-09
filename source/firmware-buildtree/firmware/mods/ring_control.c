/* Exact RT11CR stock only; Cortex-M0+. Reuse the verified unused UART callback BSS word. */
#include <stdint.h>

#ifdef RING_CONTROL_TEST
static uint8_t brightness_on = 3, brightness_off = 21;
static uint8_t sent[16], displayed[16];
static unsigned sends, displays, singles, holds, last_cause;
static short last_a, last_b;
static uint32_t control_word = 0x82d029;
static uint8_t connection_state = 2;
#include <string.h>
static void notify(const uint8_t *p) { memcpy(sent, p, 16); ++sends; }
static void display(const uint8_t *p, unsigned n) { (void)n; memcpy(displayed, p, 16); ++displays; }
static void stock_single(unsigned cause) { ++singles; last_cause=cause; }
static void stock_hold(unsigned cause, short a, short b) { ++holds; last_cause=cause; last_a=a; last_b=b; }
#else
#define brightness_on (*(volatile uint8_t *)0x20cd3b)
#define brightness_off (*(volatile uint8_t *)0x20cd3c)
#define notify ((void (*)(const uint8_t *))0x82df31)
#define display ((void (*)(const uint8_t *, unsigned))0x83b05f)
#define stock_single ((void (*)(unsigned))0x83b29b)
#define stock_hold ((void (*)(unsigned, short, short))0x838bb1)
/* Stock registration writes this reserved callback slot but never reads or passes it to ROM. */
#define control_word (*(volatile uint32_t *)0x209e84)
#define connection_state (*(volatile uint8_t *)0x209e51)
#endif

static unsigned control_mode(void)
{
    /* shortcut: a shared HID ACL can retain ownership after a crash; add a lease if bounded crash recovery is required. */
    if (connection_state != 2) {
        control_word = 0;
        return 0;
    }
    uint32_t mode = control_word ^ 0x80000000u;
    return mode <= 2 ? mode : 0;
}

static uint8_t checksum(const uint8_t *p)
{
    uint8_t sum = 0;
    for (unsigned i = 0; i < 15; ++i) sum += p[i];
    return sum;
}

static void publish(uint8_t *p)
{
    p[15] = checksum(p);
    notify(p);
}

static uint8_t glyph(uint8_t c)
{
    static const uint8_t table[43] = {
        0x3f,6,0x5b,0x4f,0x66,0x6d,0x7d,7,0x7f,0x6f,
        0x40,0x40,0x40,0x40,0x40,0x40,0x40,
        0x77,0x7c,0x39,0x5e,0x79,0x71,0x3d,0x76,6,0x1e,0x40,0x38,0x40,
        0x54,0x3f,0x73,0x40,0x50,0x6d,0x78,0x3e,0x40,0x40,0x40,0x6e,0x5b
    };
    if (!c || c == ' ') return 0;
    if (c >= 'a' && c <= 'z') c -= 32;
    return c >= '0' && c <= 'Z' ? table[c - '0'] : 0x40;
}

void qring_text_handler(const uint8_t p[16])
{
    if (!p || p[0] != 0x72 || checksum(p) != p[15]) return;
    if (p[1] == 0xf0) {
        /* Styles select stock display indicators; raw sensor LED commands stay unsupported. */
        uint8_t ack[16] = {0x72, 0xf2, p[2], 0, 1, 14, 5};
        if (p[2] == 4) {
            if (p[3] > 2) ack[3] = 2;
            else {
                control_word = p[3] ? 0x80000000u | p[3] : 0;
                ack[7] = p[3];
            }
        }
        else if (p[2] != 1) ack[3] = 3;
        publish(ack);
        return;
    }
    if (!p[2] || p[3] != 1) return;
    uint8_t frame[16] = {3, 0};
    if (p[1] >= 0x80 && p[1] <= 0x82) frame[1] = p[1] - 0x80;
    unsigned ended = 0;
    /* shortcut: five bytes from packet one only, app supplies scrolling windows. */
    for (unsigned i = 0; i < 5; ++i) {
        if (!p[4 + i]) ended = 1;
        frame[2 + i] = ended ? 0 : glyph(p[4 + i]);
    }
    frame[7] = 0x32;
    frame[8] = brightness_on;
    frame[9] = brightness_off;
    display(frame, 16);
}

void qring_button_single(unsigned cause)
{
    unsigned mode = control_mode();
    if (!mode) { stock_single(cause); return; }
    if (mode == 2) return;
    uint8_t event[16] = {0x72, 0xf1, 1, 1, (uint8_t)cause};
    publish(event);
}

void qring_button_hold(unsigned cause, short a, short b)
{
    unsigned mode = control_mode();
    if (!mode) { stock_hold(cause, a, b); return; }
    if (mode == 2) return;
    if (cause == 0x12) {
        uint8_t event[16] = {0x72, 0xf1, 1, 3, 0x12};
        publish(event);
    }
}

void qring_disconnected(void)
{
    control_word = 0;
}

#ifdef RING_CONTROL_TEST
#include <assert.h>
#include <stdio.h>
static void request(uint8_t *p) { p[15]=checksum(p); qring_text_handler(p); }
int main(void)
{
    uint8_t p[16] = {0x72,1,1,1,'H','E','L','L','O'};
    const uint8_t hello[16] = {3,0,0x76,0x79,0x38,0x38,0x3f,0x32,3,21};
    request(p); assert(displays==1 && !memcmp(displayed,hello,16));
    p[15]^=1; qring_text_handler(p); assert(displays==1);
    p[3]=2; request(p); assert(displays==1);
    p[3]=1; p[2]=0; request(p); assert(displays==1);
    p[0]=0x50; p[2]=1; request(p); assert(displays==1); p[0]=0x72;
    p[3]=1; memcpy(p+4,"Hi\0xx",5); request(p); assert(displayed[2]==0x76 && displayed[3]==6 && !displayed[4] && !displayed[6]);
    uint8_t plain[16]; memcpy(plain,displayed,16);
    for (unsigned subtype=0; subtype<256; ++subtype) {
        if (subtype==0xf0) continue;
        p[1]=subtype; request(p);
        assert(displayed[1]==(subtype>=0x80 && subtype<=0x82 ? subtype-0x80 : 0));
        displayed[1]=0; assert(!memcmp(displayed,plain,16));
    }
    for (unsigned c='a'; c<='z'; ++c) assert(glyph(c)==glyph(c-32));
    assert(glyph(0)==0 && glyph(' ')==0 && glyph(255)==0x40 && glyph('K')==0x40);
    memset(p,0,16); p[0]=0x72; p[1]=0xf0; p[2]=1; request(p);
    const uint8_t caps[7]={0x72,0xf2,1,0,1,14,5};
    assert(sends==1 && !memcmp(sent,caps,7) && sent[15]==checksum(sent));
    p[2]=2; p[3]=1; p[4]=1; p[5]=5; request(p); assert(sent[3]==3 && sent[5]==14);
    p[2]=3; request(p); assert(sent[3]==3);
    p[2]=255; request(p); assert(sent[3]==3);
    unsigned before=sends; p[15]^=1; qring_text_handler(p); qring_text_handler(0); assert(sends==before);
    qring_button_single(0x13); assert(singles==1 && last_cause==0x13 && sends==before);
    qring_button_hold(0x12,-123,456); assert(holds==1 && last_a==-123 && last_b==456 && sends==before);
    p[2]=4; p[3]=1; request(p); assert(!sent[3] && sent[7]==1 && control_word==0x80000001u);
    qring_button_single(0x13); assert(singles==1 && sent[1]==0xf1 && sent[3]==1 && sent[4]==0x13);
    assert(sent[15]==checksum(sent));
    qring_button_hold(0x12,-123,456); assert(holds==1 && sent[3]==3 && sent[4]==0x12 && sent[15]==checksum(sent));
    before=sends; qring_button_hold(0x13,0,0); assert(holds==1 && sends==before);
    p[3]=2; request(p); assert(!sent[3] && sent[7]==2 && control_word==0x80000002u);
    before=sends; qring_button_single(0x11); qring_button_hold(0x12,0,0); qring_button_hold(0x13,0,0);
    assert(singles==1 && holds==1 && sends==before);
    p[3]=3; request(p); assert(sent[3]==2 && control_word==0x80000002u);
    p[3]=0; p[15]=checksum(p)^1; qring_text_handler(p); assert(control_word==0x80000002u);
    request(p); assert(!sent[3] && !sent[7] && !control_word);
    before=sends; qring_button_single(0x11); qring_button_hold(0x13,3,4);
    assert(singles==2 && holds==2 && last_a==3 && last_b==4 && sends==before);
    p[3]=1; request(p); qring_disconnected(); assert(!control_word);
    before=sends; qring_button_single(0x11); assert(singles==3 && sends==before);
    request(p); connection_state=0; before=sends; qring_button_single(0x11);
    assert(singles==4 && sends==before && !control_word);
    connection_state=2; control_word=0x80000003u; assert(control_mode()==0);
    puts("Ring control checks passed: unchanged text/styles, frames, capabilities, custom/locked/released button routing, disconnect reset.");
    return 0;
}
#endif
