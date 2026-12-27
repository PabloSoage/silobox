// Runs instructions of all kinds, each one with other registers and memory, and tells what each one
// leaves. What a processor of 32 bits writes has to be the same as what the translator does.
//
//   each [HOW MANY] [SEED]         a line for each: its number, its code and a sum of all it leaves
//   each -v NUMBER [SEED]          all that one leaves
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct state {
    uint32_t r[13], lr, flags, control;
    uint64_t d[32];
    uint8_t memory[512];
};

void go(struct state *, uint32_t where);
__asm__(".syntax unified\n.arm\n.fpu neon-vfpv4\n.arch armv7ve\n"
        ".global go\n.type go,%function\ngo:\n"
        "push {r4-r11, lr}\nvpush {d8-d15}\npush {r0, r1}\n"
        "add r2, r0, #64\nvldmia r2!, {d0-d15}\nvldmia r2!, {d16-d31}\n"
        "ldr r2, [r0, #60]\nvmsr fpscr, r2\n"
        "ldr r2, [r0, #56]\nmsr APSR_nzcvqg, r2\n"
        "ldr lr, [r0, #52]\nldmia r0, {r0-r12}\nldr pc, [sp, #4]\n"
        ".global back\n.type back,%function\nback:\n"
        "push {r0}\nldr r0, [sp, #4]\nstr lr, [r0, #52]\nstmib r0, {r1-r12}\npop {r1}\nstr r1, [r0]\n"
        "mrs r1, cpsr\nstr r1, [r0, #56]\nvmrs r1, fpscr\nstr r1, [r0, #60]\n"
        "add r2, r0, #64\nvstmia r2!, {d0-d15}\nvstmia r2!, {d16-d31}\n"
        "mov r1, #0\nvmsr fpscr, r1\n"
        "add sp, sp, #8\nvpop {d8-d15}\npop {r4-r11, pc}\n");
extern char back[];

// 0 and 1 are as they are. `c` is a condition, the letters of registers are never 13 nor 15, those
// that are capital are not the same as others that are, `.` is any bit. `B` is the register with an
// address, and `O` one with a small number.
static const struct {
    const char *name, *code;
} wide[] = {
    {"data imm", "cccc001oooo.nnnndddd............"},
    {"data reg", "cccc000oooo.nnnndddd.......0mmmm"},
    {"data by reg", "cccc000oooo.nnnnddddssss0..1mmmm"},
    {"movw", "cccc00110000....dddd............"},
    {"movt", "cccc00110100....dddd............"},
    {"mul", "cccc0000000.dddd0000ssss1001mmmm"},
    {"mla", "cccc0000001.ddddaaaassss1001mmmm"},
    {"mls", "cccc00000110ddddaaaassss1001mmmm"},
    {"umaal", "cccc00000100DDDDAAAAssss1001mmmm"},
    {"long", "cccc00001...DDDDAAAAssss1001mmmm"},
    {"smlaxy", "cccc00010000ddddaaaassss1..0mmmm"},
    {"smlawy", "cccc00010010ddddaaaassss1.00mmmm"},
    {"smulwy", "cccc00010010dddd0000ssss1.10mmmm"},
    {"smlalxy", "cccc00010100DDDDAAAAssss1..0mmmm"},
    {"smulxy", "cccc00010110dddd0000ssss1..0mmmm"},
    {"qadd", "cccc00010..0nnnndddd00000101mmmm"},
    {"clz", "cccc000101101111dddd11110001mmmm"},
    {"mrs", "cccc000100001111dddd000000000000"},
    {"msr", "cccc00010010..00111100000000mmmm"},
    {"parallel", "cccc01100ppennnndddd1111ggg1mmmm"},
    {"pkh", "cccc01101000nnnndddd......01mmmm"},
    {"sel", "cccc01101000nnnndddd11111011mmmm"},
    {"ssat", "cccc0110101.....dddd......01mmmm"},
    {"usat", "cccc0110111.....dddd......01mmmm"},
    {"ssat16", "cccc01101010....dddd11110011mmmm"},
    {"usat16", "cccc01101110....dddd11110011mmmm"},
    {"extend", "cccc01101.10nnnndddd..000111mmmm"},
    {"extend half", "cccc01101.11nnnndddd..000111mmmm"},
    {"extend two", "cccc01101.00nnnndddd..000111mmmm"},
    {"extend alone", "cccc01101.1.1111dddd..000111mmmm"},
    {"rev", "cccc011010111111dddd1111.011mmmm"},
    {"rbit", "cccc011011111111dddd1111.011mmmm"},
    {"smlad", "cccc01110000ddddaaaassss0..1mmmm"},
    {"smuad", "cccc01110000dddd1111ssss0..1mmmm"},
    {"smlald", "cccc01110100DDDDAAAAssss0..1mmmm"},
    {"smmla", "cccc01110101ddddaaaassss00.1mmmm"},
    {"smmul", "cccc01110101dddd1111ssss00.1mmmm"},
    {"smmls", "cccc01110101ddddaaaassss11.1mmmm"},
    {"sdiv", "cccc01110001dddd1111ssss0001mmmm"},
    {"udiv", "cccc01110011dddd1111ssss0001mmmm"},
    {"usad8", "cccc01111000dddd1111ssss0001mmmm"},
    {"usada8", "cccc01111000ddddaaaassss0001mmmm"},
    {"bfi", "cccc0111110wwwwwddddlllll001mmmm"},
    {"bfc", "cccc0111110wwwwwddddlllll0011111"},
    {"sbfx", "cccc0111101xxxxxddddlllll101mmmm"},
    {"ubfx", "cccc0111111xxxxxddddlllll101mmmm"},
    {"ldr imm", "cccc0101..01BBBBTTTT00000......."},
    {"str imm", "cccc0101..00BBBBTTTT00000......."},
    {"ldr imm keeps", "cccc0101..11BBBBTTTT00000......."},
    {"str imm keeps", "cccc0101..10BBBBTTTT00000......."},
    {"ldr imm after", "cccc0100..01BBBBTTTT00000......."},
    {"str imm after", "cccc0100..00BBBBTTTT00000......."},
    {"ldr reg", "cccc0111...1BBBBTTTT000...00OOOO"},
    {"str reg", "cccc0111...0BBBBTTTT000...00OOOO"},
    {"ldr reg after", "cccc0110..01BBBBTTTT000...00OOOO"},
    {"str reg after", "cccc0110..00BBBBTTTT000...00OOOO"},
    {"ldrh imm", "cccc0001.1.1BBBBTTTT0...1011...."},
    {"ldrsb imm", "cccc0001.1.1BBBBTTTT0...1101...."},
    {"ldrsh imm", "cccc0001.1.1BBBBTTTT0...1111...."},
    {"strh imm", "cccc0001.1.0BBBBTTTT0...1011...."},
    {"ldrsh reg", "cccc0001.0.1BBBBTTTT000011.1OOOO"},
    {"ldrh after", "cccc0000.001BBBBTTTT00001011OOOO"},
    {"strh after", "cccc0000.100BBBBTTTT0...1011...."},
    {"ldrd", "cccc0001.1.0BBBBPPPP0...1101..00"},
    {"strd", "cccc0001.1.0BBBBPPPP0...1111..00"},
    {"ldrd reg", "cccc0001.0.0BBBBPPPP00001101OOOO"},
    {"ldm", "cccc100..0.1BBBB0..0.........00."},
    {"stm", "cccc100..0.0BBBB0..0............"},
    {"ldrex", "1110000110.1BBBBTTTT111110011111"},
    {"vfp two", "cccc11100D..nnnndddd101pN.M0mmmm"},
    {"vfp mul", "cccc11100D10nnnndddd101pN.M0mmmm"},
    {"vfp div", "cccc11101D00nnnndddd101pN0M0mmmm"},
    {"vfp fma", "cccc11101D01nnnndddd101pN.M0mmmm"},
    {"vfp fma2", "cccc11101D10nnnndddd101pN.M0mmmm"},
    {"vfp imm", "cccc11101D11iiiidddd101p0000iiii"},
    {"vfp one", "cccc11101D11000.dddd101p.1M0mmmm"},
    {"vfp half", "cccc11101D11001.dddd1010.1M0mmmm"},
    {"vfp cmp", "cccc11101D110100dddd101p.1M0mmmm"},
    {"vfp cmp zero", "cccc11101D110101dddd101p.1000000"},
    {"vfp resize", "cccc11101D110111dddd101p11M0mmmm"},
    {"vfp from int", "cccc11101D111000dddd101p.1M0mmmm"},
    {"vfp to int", "cccc11101D11110.dddd101p.1M0mmmm"},
    {"vfp to fixed", "cccc11101D11111.dddd101p.1F0ffff"},
    {"vfp from fixed", "cccc11101D11101.dddd101p.1F0ffff"},
    {"vmov single", "cccc1110000.nnnntttt1010N0010000"},
    {"vmov two", "cccc1100010.xxxxTTTT101100M1mmmm"},
    {"vmov to part", "cccc11100..0nnnntttt1011N..10000"},
    {"vmov from part", "cccc1110...1nnnntttt1011N..10000"},
    {"vdup reg", "cccc11101.q0nqqqtttt1011N0.10000"},
    {"vmrs flags", "cccc1110111100011111101000010000"},
    {"vldr", "cccc1101.D01BBBBdddd101p00......"},
    {"vstr", "cccc1101.D00BBBBdddd101p00......"},
    {"vldm", "cccc11001D.1BBBB0ddd1011000000z0"},
    {"vldm single", "cccc11001D.1BBBB0ddd1010000000zz"},
    {"vstm", "cccc11001D.0BBBB0ddd1011000000z0"},
    {"vldm large", "cccc110010.1BBBB0ddd10110000zzz0"},
    {"vldmdb", "cccc11010D11BBBB0ddd1010000000zz"},
    {"neon same", "1111001U0Dzznnnndddd0oooNqMommmm"},
    {"neon same2", "1111001U0Dzznnnndddd1oooNqMommmm"},
    {"neon float", "1111001U0Dz0nnnndddd11ooNqMommmm"},
    {"neon shift", "1111001U1Diiiiiidddd0oooiqM1mmmm"},
    {"neon shift narrow", "1111001U1D0iiiiidddd100o0oM1mmmm"},
    {"neon shift long", "1111001U1D0iiiiidddd101000M1mmmm"},
    {"neon fixed", "1111001U1D1iiiiidddd111o0qM1mmmm"},
    {"neon wide", "1111001U1Dzznnnnddddoooo.0M0mmmm"},
    {"neon by part", "1111001U1Dzznnnnddddoooo.1M0mmmm"},
    {"neon one", "111100111D11zzoodddd0ooooqM0mmmm"},
    {"neon one float", "111100111D111001dddd0ooooqM0mmmm"},
    {"neon one conv", "111100111D111011dddd0ooooqM0mmmm"},
    {"neon two", "111100111D11zz10dddd000ooqM0mmmm"},
    {"neon narrow", "111100111D11zz10dddd001o.oM0mmmm"},
    {"vext", "111100101D11nnnndddd....NqM0mmmm"},
    {"vtbl", "111100111D1100nndddd10..N.M0mmmm"},
    {"vdup part", "111100111D11....dddd11000qM0mmmm"},
    {"neon imm", "1111001i1D000iiidddd....0q.1iiii"},
    {"vld1", "111101000D10BBBB0ddd0111zz0011x1"},
    {"vld1 two", "111101000D10BBBB0ddd1010zz001101"},
    {"vld1 four", "111101000D10BBBB0ddd0010zz001101"},
    {"vld2", "111101000D10BBBB0ddd100.zz001101"},
    {"vld2 four", "111101000D10BBBB0ddd0011zz001111"},
    {"vld3", "111101000D10BBBB0ddd010.zz001101"},
    {"vld4", "111101000D10BBBB0ddd000.zz001101"},
    {"vst1", "111101000D00BBBB0ddd0010zz001101"},
    {"vst2", "111101000D00BBBB0ddd100.zz001101"},
    {"vst3", "111101000D00BBBB0ddd010.zz001101"},
    {"vst4", "111101000D00BBBB0ddd000.zz00OOOO"},
    {"vld lane", "111101001D10BBBB0dddzzoo....1101"},
    {"vst lane", "111101001D00BBBB0dddzzoo....1111"},
    {"vld all", "111101001D10BBBB0ddd11oozz.01101"},
};
static const struct {
    const char *name, *code;
} narrow[] = {
    {"t shift", "000xx......nnnddd"},
    {"t add", "00011......nnnddd"},
    {"t imm", "001............."},
    {"t alu", "010000oooommmddd"},
    {"t add high", "01000100.0mmmddd"},
    {"t cmp high", "01000101.1mmmddd"},
    {"t mov high", "01000110.0mmmddd"},
    {"t adr", "10100..........."},
    {"t extend", "10110010..mmmddd"},
    {"t rev", "1011101000mmmddd"},
    {"t rev16", "1011101001mmmddd"},
    {"t revsh", "1011101011mmmddd"},
    {"t2 data reg", "1110101oooo.nnnn 0...ddddss..mmmm"},
    {"t2 data imm", "11110.0oooo.nnnn 0...dddd........"},
    {"t2 mov imm", "11110.0001..1111 0...dddd........"},
    {"t2 addw", "11110.100000nnnn 0...dddd........"},
    {"t2 subw", "11110.101010nnnn 0...dddd........"},
    {"t2 movw", "11110.100100.... 0...dddd........"},
    {"t2 movt", "11110.101100.... 0...dddd........"},
    {"t2 ssat", "1111001100.0nnnn 0...dddd..0....."},
    {"t2 usat", "1111001110.0nnnn 0...dddd..0....."},
    {"t2 bfx", "111100110100nnnn 0lllddddll0xxxxx"},
    {"t2 ubfx", "111100111100nnnn 0lllddddll0xxxxx"},
    {"t2 bfi", "111100110110nnnn 0lllddddll0wwwww"},
    {"t2 shift reg", "111110100...nnnn 1111dddd0000mmmm"},
    {"t2 extend", "111110100ooonnnn 1111dddd10..mmmm"},
    {"t2 extend2", "111110100ooo1111 1111dddd10..mmmm"},
    {"t2 parallel", "111110101ooonnnn 1111dddd0.gemmmm"},
    {"t2 q", "111110101000nnnn 1111dddd10..mmmm"},
    {"t2 rev", "111110101001nnnn 1111dddd10..mmmm"},
    {"t2 sel", "111110101010nnnn 1111dddd1000mmmm"},
    {"t2 clz", "111110101011nnnn 1111dddd1000mmmm"},
    {"t2 mla", "111110110000nnnn aaaadddd000.mmmm"},
    {"t2 mul", "111110110000nnnn 1111dddd0000mmmm"},
    {"t2 part", "111110110oo1nnnn aaaadddd00..mmmm"},
    {"t2 dual", "111110110ooonnnn aaaadddd000.mmmm"},
    {"t2 dual2", "111110110ooonnnn 1111dddd000.mmmm"},
    {"t2 long", "111110111oo0nnnn AAAADDDD0000mmmm"},
    {"t2 long part", "111110111100nnnn AAAADDDD10..mmmm"},
    {"t2 long dual", "11111011110.nnnn AAAADDDD110.mmmm"},
    {"t2 umaal", "111110111110nnnn AAAADDDD0110mmmm"},
    {"t2 div", "1111101110.1nnnn 1111dddd1111mmmm"},
    {"t2 ldr", "11111000 1..1BBBB TTTT00000......."},
    {"t2 ldrs", "11111001 10.1BBBB TTTT00000......."},
    {"t2 str", "11111000 1..0BBBB TTTT00000......."},
    {"t2 ldr back", "11111000 0..1BBBB TTTT11000......."},
    {"t2 ldr keeps", "11111000 0..1BBBB TTTT1..10......."},
    {"t2 str keeps", "11111000 0..0BBBB TTTT1..10......."},
    {"t2 ldr reg", "11111000 0..1BBBB TTTT000000..OOOO"},
    {"t2 ldrd", "11101001 .1.1BBBB TTTTVVVV000....."},
    {"t2 strd", "11101000 .110BBBB TTTTVVVV000....."},
    {"t2 ldm", "1110100010.1BBBB 0..0.........00."},
    {"t2 stm", "1110100100.0BBBB 0..0............"},
    {"t2 pkh", "111010101100nnnn 0...dddd...0mmmm"},
    {"t2 neon", "111U11110Dzznnnn dddd0oooNqMommmm"},
    {"t2 vld1", "111110010D10BBBB 0ddd0010zz001101"},
};
enum { WIDE = sizeof wide / sizeof *wide, NARROW = sizeof narrow / sizeof *narrow };

static uint64_t seed;
static uint32_t any(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return (uint32_t)(seed >> 16);
}

static uint32_t number(void) {
    static const uint32_t good[] = {0, 1, 2, 31, 32, 33, 0xff, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0x80000001, 0xffffffff, 0xfffffffe, 0x80008000, 0x7fff7fff};
    uint32_t r = any();
    return r % 3 ? any() : good[(r >> 8) % (sizeof good / 4)];
}

// None is so small that vectors would take it as zero, as that is the only thing that is not the same.
static uint32_t single(void) {
    static const uint32_t good[] = {0, 0x80000000, 0x3f800000, 0xbf800000, 0x40490fdb, 0x7f800000, 0xff800000, 0x7fc00000, 0x4f000000, 0xcf000000, 0x4b7fffff, 0x3f000000, 0x3effffff, 0x42fe0000};
    uint32_t r = any();
    return r % 3 ? (any() & 0x80ffffff) | (100 + any() % 60) << 23 >> 0 & 0x7f800000 | (any() & 0x7fffff) : good[(r >> 8) % (sizeof good / 4)];
}

static uint64_t both(void) {
    uint32_t r = any();
    if (r % 4 == 0) {
        static const uint64_t good[] = {0, 1ull << 63, 0x3ff0000000000000, 0xbff8000000000000, 0x7ff0000000000000, 0x7ff8000000000000, 0x41dfffffffc00000, 0xc1e0000000000000, 0x3fe0000000000000};
        return r & 0x100 ? good[(r >> 9) % 9] : ((uint64_t)((r >> 9 & 1) << 11 | (1000 + any() % 60)) << 52) | (uint64_t)(any() & 0xfffff) << 32 | any();
    }
    if (r % 4 == 1) return (uint64_t)number() << 32 | number();
    return (uint64_t)single() << 32 | single();
}

static uint8_t *area;
static uint32_t make(const char *text, int *is_long) {
    uint32_t out = 0;
    int bits = 0;
    uint32_t values[128];
    uint8_t used = 0;
    memset(values, 0xff, sizeof values);
    uint16_t taken = 1 << 13 | 1 << 15;
    for (const char *p = text; *p; p++)
        if (*p == 'B') taken |= 1 << 8;
        else if (*p == 'O') taken |= 1 << 9;
    (void)used;
    int left[128] = {0};
    for (const char *p = text; *p; p++) left[(int)*p]++;
    int first = 1;
    for (const char *p = text; *p; p++) {
        char c = *p;
        if (c == ' ') continue;
        uint32_t bit;
        if (c == '0' || c == '1') bit = c - '0';
        else if (c == 'B' || c == 'O' || (strchr("nmdsatADTPVc", c) && left[(int)c] >= 0 && values[(int)c] != 0xffffffff) || (strchr("nmdsatADTPVc", c) && left[(int)c] >= 4)) {
            if (values[(int)c] == 0xffffffff) {
                uint32_t v;
                if (c == 'B') v = 8;
                else if (c == 'O') v = 9;
                else if (c == 'c') v = any() % 3 ? 14 : any() % 14;
                else if (strchr("ADTPV", c)) {
                    do v = any() & (c == 'P' ? 14 : 15); while (taken >> v & 1 || (c == 'P' && taken >> (v + 1) & 1) || v == 14);
                    taken |= 1 << v;
                } else
                    do v = any() & 15; while (left[(int)c] == 4 && (v == 13 || v == 15));
                values[(int)c] = v;
            }
            left[(int)c]--;
            bit = values[(int)c] >> (left[(int)c] & 3) & 1;
        } else bit = any() & 1;
        (void)first;
        out = out << 1 | bit;
        bits++;
    }
    *is_long = bits > 17;
    return out;
}

static uint32_t field(uint32_t w, int first, int count) { return w >> first & ((1u << count) - 1); }

// Those that the processor may do in any way it likes.
static int is_strange(const char *name, uint32_t w, int thumb) {
    if (!strcmp(name, "data by reg") || !strcmp(name, "data reg") || !strcmp(name, "data imm"))
        // Those that only look have to set flags.
        return field(w, 23, 2) == 2 && !field(w, 20, 1);
    if (!strcmp(name, "bfi") || !strcmp(name, "bfc")) return field(w, 16, 5) < field(w, 7, 5) || (!strcmp(name, "bfi") && field(w, 0, 4) == 15);
    if (!strcmp(name, "sbfx") || !strcmp(name, "ubfx")) return field(w, 16, 5) + field(w, 7, 5) > 31;
    if (!strcmp(name, "t2 bfx") || !strcmp(name, "t2 ubfx")) return field(w, 0, 5) + (field(w, 12, 3) << 2 | field(w, 6, 2)) > 31;
    if (!strcmp(name, "t2 bfi")) return field(w, 0, 5) < (field(w, 12, 3) << 2 | field(w, 6, 2));
    if (!strcmp(name, "ldm") || !strcmp(name, "stm") || !strcmp(name, "t2 ldm") || !strcmp(name, "t2 stm"))
        return !(w & 0xffff) || __builtin_popcount(w & 0xffff) < 2 || w >> 8 & 1 || (w >> 13 & 1);
    if (strstr(name, "ldrd") && !thumb) return field(w, 24, 1) == 0 && field(w, 21, 1);
    if (!strcmp(name, "ldrex")) return field(w, 21, 2) == 1;
    if (!strcmp(name, "swp")) return field(w, 0, 4) == 8;
    if (!strcmp(name, "msr")) return !field(w, 18, 2);
    if (!strcmp(name, "vmov two")) return field(w, 16, 4) == 13 || field(w, 16, 4) == 15 || field(w, 16, 4) == field(w, 12, 4) || 0;
    if (!strcmp(name, "vmov single") || strstr(name, "vmov") || !strcmp(name, "vdup reg")) return 0;
    if (!strncmp(name, "vldm", 4) || !strcmp(name, "vstm")) return !field(w, 0, 8);
    if (!strcmp(name, "vtbl")) return (field(w, 7, 1) << 4 | field(w, 16, 4)) + field(w, 8, 2) > 31;
    if (!strcmp(name, "neon two")) return (field(w, 22, 1) << 4 | field(w, 12, 4)) == (field(w, 5, 1) << 4 | field(w, 0, 4));
    if (!strcmp(name, "t2 q")) return 0;
    if (!strcmp(name, "t2 rev") || !strcmp(name, "t2 clz")) return field(w, 16, 4) != field(w, 0, 4);
    if (!strcmp(name, "neon wide") || !strcmp(name, "neon by part")) return field(w, 20, 2) == 3;
    if (!strcmp(name, "parallel")) return !field(w, 20, 2) || field(w, 5, 3) == 5 || field(w, 5, 3) == 6;
    if (strstr(name, "fixed") && !strncmp(name, "vfp", 3)) return !field(w, 7, 1) && (field(w, 0, 4) << 1 | field(w, 5, 1)) > 16;
    if (!strcmp(name, "t2 usat") || !strcmp(name, "t2 ssat")) return field(w, 21, 1) && !field(w, 12, 3) && !field(w, 6, 2) && field(w, 4, 1);
    if (!strcmp(name, "t2 data reg")) return field(w, 21, 4) == 6 || (field(w, 16, 4) == 15 && 1) || (field(w, 8, 4) == 15);
    if (!strcmp(name, "t2 data imm")) {
        // Repeated zeros.
        uint32_t v = field(w, 26, 1) << 3 | field(w, 12, 3);
        return v >= 1 && v <= 3 && !field(w, 0, 8);
    }
    if (!strcmp(name, "t cmp high")) return (field(w, 7, 1) << 3 | field(w, 0, 3)) == 15 || field(w, 3, 4) == 15 || field(w, 3, 4) == 13 || (field(w, 7, 1) << 3 | field(w, 0, 3)) == 13 || (!field(w, 7, 1) && !field(w, 6, 1));
    if (!strcmp(name, "t add high") || !strcmp(name, "t mov high")) return (field(w, 7, 1) << 3 | field(w, 0, 3)) == 15 || (field(w, 7, 1) << 3 | field(w, 0, 3)) == 13;
    if (!strcmp(name, "t2 long")) return 0;
    return 0;
}

static sigjmp_buf out;
static volatile int bad;
static void stopped(int s) {
    bad = s;
    siglongjmp(out, 1);
}

int main(int count, char **words) {
    int shows = count > 1 && !strcmp(words[1], "-v");
    int only = shows ? atoi(words[2]) : -1;
    int all = shows ? only + 1 : count > 1 ? atoi(words[1]) : 20000;
    uint64_t start = count > 2 + shows ? strtoull(words[2 + shows], 0, 0) : 1;
    uint32_t *code = mmap((void *)0x10000000, 4096, 7, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    struct state *s = mmap((void *)0x20000000, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    area = s->memory;
    struct sigaction action = {.sa_handler = stopped, .sa_flags = SA_NODEFER};
    int signals[] = {SIGILL, SIGSEGV, SIGBUS, SIGFPE, SIGTRAP};
    for (unsigned i = 0; i < 5; i++) sigaction(signals[i], &action, 0);
    for (int i = shows ? only : 0; i < all; i++) {
        seed = (start * 0x9e3779b97f4a7c15ull) ^ ((uint64_t)(i + 1) * 0xbf58476d1ce4e5b9ull);
        any(), any();
        int which = i % (WIDE + NARROW), thumb = which >= WIDE, is_long = 1;
        const char *name = thumb ? narrow[which - WIDE].name : wide[which].name;
        uint32_t w;
        do w = make(thumb ? narrow[which - WIDE].code : wide[which].code, &is_long); while (is_strange(name, w, thumb));
        for (int r = 0; r < 13; r++) s->r[r] = number();
        s->lr = number();
        s->r[8] = (uint32_t)(area + 192);
        s->r[9] = any() & (strstr(name, "ldrd") ? 12 : 15);
        s->flags = any() & 0xf80f0000;
        s->control = any() % 4 ? 0 : (any() & 3) << 22;
        for (int r = 0; r < 32; r++) s->d[r] = both();
        // Vectors of 64 bits do not take what is almost zero as zero, and there is more than one that is
        // not a number.
        if (strstr(name, "neon") || !strncmp(name, "t2 neon", 7))
            for (int r = 0; r < 64; r++) {
                uint32_t *p = (uint32_t *)s->d + r, e = *p >> 23 & 255;
                if (!e) *p &= 0x80000000;
                if (e == 255 && *p << 9) *p = 0x7fc00000;
            }
        for (int r = 0; r < 128; r++) ((uint32_t *)s->memory)[r] = any() % 2 ? number() : single();
        uint16_t *half = (uint16_t *)code;
        int at = 0;
        if (!thumb) {
            code[0] = w;
            code[1] = 0xe51ff004;
            code[2] = (uint32_t)back;
        } else {
            if (is_long) half[at++] = w >> 16;
            half[at++] = w;
            if (at & 1) half[at++] = 0xbf00;
            half[at++] = 0xf8df, half[at++] = 0xf000;
            *(uint32_t *)(half + at) = (uint32_t)back;
        }
        __builtin___clear_cache((char *)code, (char *)code + 32);
        if (shows) printf("%s %08x\n", name, w), fflush(stdout);
        bad = 0;
        if (!sigsetjmp(out, 0)) go(s, (uint32_t)code | thumb);
        // What is not told: bits of the processor that programs do not use.
        s->flags &= 0xf80f0000;
        s->control &= ~0x9fu;
        uint64_t sum = bad;
        if (!bad)
            for (uint32_t *p = (uint32_t *)s; p < (uint32_t *)(s + 1); p++) sum = (sum ^ *p) * 0x100000001b3ull, sum ^= sum >> 29;
        if (!shows) printf("%d %s %08x %016llx\n", i, name, w, (unsigned long long)sum);
        if (shows) {
            printf("signal %d\n", bad);
            for (int r = 0; r < 16; r++) printf("%08x%c", ((uint32_t *)s)[r], r % 8 == 7 ? '\n' : ' ');
            for (int r = 0; r < 32; r++) printf("%016llx%c", (unsigned long long)s->d[r], r % 4 == 3 ? '\n' : ' ');
            for (int r = 0; r < 128; r++) printf("%08x%c", ((uint32_t *)s->memory)[r], r % 8 == 7 ? '\n' : ' ');
        }
    }
}
