#include <stdint.h>
#include <stddef.h>

static uint32_t vapp_checksum(const unsigned char *buf, size_t len) {
    uint32_t acc = 0x7F454C46u;
    for (size_t i = 0; i < len; i++) {
        acc ^= (uint32_t)buf[i];
        acc = (acc << 3) | (acc >> 29);
    }
    return acc;
}

int vapp_guard_init(void) {
    const unsigned char magic[4] = {0x7F, 0x45, 0x4C, 0x46};
    return vapp_checksum(magic, sizeof(magic)) != 0;
}

uint32_t vapp_guard_signature(const unsigned char *data, size_t len) {
    if (!data || len == 0) return 0;
    return vapp_checksum(data, len);
}
