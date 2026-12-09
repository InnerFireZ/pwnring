/* COLMI R12 RT11CR_1.00.09_260424 base only. Compile for Cortex-M0+, never Cortex-M4.
 * Stock SHA256: 3f27c47d5ab829ad768e4f4dcfb2aa5153f36dcbb1e3defd721520920ce5a3fb
 * Proposed hook: existing command-0x72 call at 0x82c6d8; preserve its original bytes.
 */
#include <stdbool.h>
#include <stdint.h>

static uint8_t glyph(uint8_t c)
{
    static const uint8_t digits[] = {0x3f, 0x06, 0x5b, 0x4f, 0x66, 0x6d, 0x7d, 0x07, 0x7f, 0x6f};
    if (c >= '0' && c <= '9') return digits[c - '0'];
    if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    switch (c) {
    case 0: case ' ': return 0;
    case 'A': return 0x77;
    case 'B': return 0x7c;
    case 'C': return 0x39;
    case 'D': return 0x5e;
    case 'E': return 0x79;
    case 'F': return 0x71;
    case 'G': return 0x3d;
    case 'H': return 0x76;
    case 'I': return 0x06;
    case 'J': return 0x1e;
    case 'L': return 0x38;
    case 'N': return 0x54;
    case 'O': return 0x3f;
    case 'P': return 0x73;
    case 'R': return 0x50;
    case 'S': return 0x6d;
    case 'T': return 0x78;
    case 'U': return 0x3e;
    case 'Y': return 0x6e;
    case 'Z': return 0x5b;
    default: return 0x40;
    }
}

#ifdef TEXT_HANDLER_TEST
static uint8_t captured[16];
static unsigned display_calls;
static uint8_t brightness_on(void) { return 3; }
static uint8_t brightness_off(void) { return 21; }
static void submit(const uint8_t frame[16])
{
    for (unsigned i = 0; i < 16; ++i) captured[i] = frame[i];
    ++display_calls;
}
#else
static uint8_t brightness_on(void) { return *(volatile uint8_t *)0x20cd3b; }
static uint8_t brightness_off(void) { return *(volatile uint8_t *)0x20cd3c; }
static void submit(const uint8_t frame[16])
{
    ((void (*)(const uint8_t *, unsigned))0x83b05f)(frame, 16);
}
#endif

void qring_text_handler(const uint8_t packet[16])
{
    uint8_t sum = 0;
    if (!packet || packet[0] != 0x72 || packet[2] == 0 || packet[3] != 1) return;
    for (unsigned i = 0; i < 15; ++i) sum = (uint8_t)(sum + packet[i]);
    if (sum != packet[15]) return;
    uint8_t frame[16] = {3, 0};
    bool ended = false;
    /* shortcut: first five bytes of the first packet only; add scrolling/reassembly after hardware validation. */
    for (unsigned i = 0; i < 5; ++i) {
        if (!packet[4 + i]) ended = true;
        frame[2 + i] = ended ? 0 : glyph(packet[4 + i]);
    }
    frame[7] = 0x32; /* Stock display timeout field; keep the existing brightness. */
    frame[8] = brightness_on();
    frame[9] = brightness_off();
    submit(frame);
}

#ifdef TEXT_HANDLER_TEST
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void checksum(uint8_t p[16])
{
    p[15] = 0;
    for (unsigned i = 0; i < 15; ++i) p[15] = (uint8_t)(p[15] + p[i]);
}
int main(void)
{
    uint8_t p[16] = {0x72, 1, 1, 1, 'H', 'E', 'L', 'L', 'O', 0, 0, 0, 0, 0, 0, 0xe9};
    const uint8_t hello[16] = {3, 0, 0x76, 0x79, 0x38, 0x38, 0x3f, 0x32, 3, 21};
    qring_text_handler(p);
    assert(display_calls == 1 && memcmp(captured, hello, 16) == 0);
    p[15] ^= 1;
    qring_text_handler(p);
    assert(display_calls == 1);
    p[0] = 0x50; checksum(p);
    qring_text_handler(p);
    assert(display_calls == 1);
    p[0] = 0x72; p[2] = 2; p[3] = 2; checksum(p);
    qring_text_handler(p);
    assert(display_calls == 1);
    p[3] = 1; memcpy(p + 4, "12345", 5); checksum(p);
    qring_text_handler(p);
    const uint8_t numbers[5] = {6, 0x5b, 0x4f, 0x66, 0x6d};
    assert(display_calls == 2 && memcmp(captured + 2, numbers, 5) == 0);
    p[2] = 0; checksum(p); qring_text_handler(p);
    qring_text_handler(NULL);
    assert(display_calls == 2);
    p[2] = 1; memcpy(p + 4, "Hi\0xx", 5); checksum(p);
    qring_text_handler(p);
    assert(captured[2] == 0x76 && captured[3] == 6 && captured[4] == 0 && captured[6] == 0);
    assert(glyph(0xff) == 0x40 && glyph(' ') == 0);
    puts("Text-handler checks passed: HELLO, digits, invalid frames, multi-packet handling, termination.");
}
#endif
