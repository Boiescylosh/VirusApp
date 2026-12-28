// ANAK ANJING LAGI NYARI CODE

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define VAPP_ELF_MAGIC 0x464C457Fu
#define VAPP_GUARD_VERSION 0x00020000u

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t checksum;
    uint32_t flags;
} vapp_guard_header_t;

static uint32_t vapp_rotl32(uint32_t value, unsigned int shift) {
    return (value << shift) | (value >> (32u - shift));
}

static uint32_t vapp_mix_block(uint32_t acc, const uint8_t *data, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        acc ^= (uint32_t)data[i];
        acc = vapp_rotl32(acc, 5u) * 2654435761u;
    }
    return acc;
}

uint32_t vapp_guard_signature(const uint8_t *data, size_t len) {
    uint32_t acc = VAPP_ELF_MAGIC;
    if (data == NULL || len == 0) {
        return 0u;
    }
    acc = vapp_mix_block(acc, data, len);
    return acc ^ (uint32_t)len;
}

int vapp_guard_verify_header(const void *buffer, size_t size) {
    const vapp_guard_header_t *hdr;
    uint32_t expected;

    if (buffer == NULL || size < sizeof(vapp_guard_header_t)) {
        return -1;
    }

    hdr = (const vapp_guard_header_t *)buffer;
    if (hdr->magic != VAPP_ELF_MAGIC) {
        return -2;
    }

    expected = vapp_guard_signature((const uint8_t *)buffer,
                                    size - sizeof(vapp_guard_header_t));
    if (hdr->checksum != expected) {
        return -3;
    }
    return 0;
}

uint32_t vapp_guard_version(void) {
    return VAPP_GUARD_VERSION;
}
