#include "ping.h"
#include <stdlib.h>

uint8 *evalicmp(icmp_t *pkt) {
  uint8 *p, *ret;
  uint16 size;
  uint16 check;

  struct s_rawicmp rawpkt;
  struct s_rawicmp *rawptr;

  if (!pkt || !pkt->data)
    return (uint8 *)0;

  switch (pkt->kind) {
  case echo:
    rawpkt.type = 8;
    rawpkt.code = 0;

    break;
  case echoreply:
    rawpkt.type = 0;
    rawpkt.code = 0;

    break;
  default:
    return (uint8 *)0;
    break;
  }

  rawpkt.checksum = 0;
  size = sizeof(struct s_rawicmp) + pkt->size;

  // if size an odd number increase by 1, 16 bit boundary
  if (size % 2)
    size++;

  p = malloc((uint8)size);
  ret = p;
  assert(p);
  zero((uint8 *)p, pkt->size);
  // memset($1 p, 0, pkt->size);

  // copy headers
  copy(p, (uint8 *)&rawpkt, sizeof(struct s_icmp));
  // copy data
  p += sizeof(struct s_rawicmp);
  copy(p, pkt->data, pkt->size);

  check = checksum(ret, size);
  rawptr = (struct s_rawicmp *)ret;
  rawptr->checksum = check;

  return ret;
}

void zero(uint8 *p, uint16 s) { memset((uint8 *)p, 0, s); }

void copy(uint8 *dst, uint8 *src, uint16 size) {
  uint16 n;
  uint8 *sptr, *dptr;

  // while n !0 decrement
  for (dptr = dst, sptr = src, n = size; n; n--) {
    // set equal and advance
    *dptr++ = *sptr++;
  }

  return;
}

void printhex(const uint8 *d, uint16 s) {
  for (int i = 0; i < s; i++) {
    printf("%02x", *d++);
  }
}

void showicmp(icmp_t *pkt) {
  if (!pkt)
    return;

  printf("kind:\t %s\nsize:\t %d\n",
         (pkt->kind == echo) ? "echo" : "echo reply", (uint8)pkt->size);
  if (pkt->data)
    printhex(pkt->data, pkt->size);
  printf("\n");
}

// ip pkt size field 16 bits
// (65535 - headers) is max icmp data size
#define ICMP_MAX_DATA_SIZE 65507

icmp_t *mkicmp(type kind, const uint8 *data, uint16 size) {
  if (data == NULL || size == 0) {
    return NULL;
  }

  // size of icmp struct headers + data
  uint16 n = sizeof(icmp_t) + size;

  if (n > ICMP_MAX_DATA_SIZE)
    return NULL;

  icmp_t *p = malloc(n);

  if (p) {
    memset(p, 0, n);

    p->kind = kind;
    p->size = size;
    p->data = data;
  }

  return p;
}

uint16 checksum(uint8 *pkt, uint16 size) {
  uint16 *p;
  uint32 acc, b;
  uint16 carry;
  uint16 n;
  uint16 sum;

  acc = 0;

  for (n = size, p = (uint16 *)pkt; n; n -= 2, p++) {
    b = *p;
    acc += b;
  }

  carry = ((acc & 0xffff0000) >> 16);
  sum = (acc & 0x0000ffff);

  return ~(sum + carry);
}

// type char[6] hardcoded for now
#define MSG "Hello"

int main(int argc, char *argv[]) {

  // 16bi ip pkt max len
  uint16_t icmp_msg_len = sizeof(MSG) - 1;
  uint8_t *icmp_message = malloc(icmp_msg_len);

  if (icmp_message == NULL)
    return EXIT_FAILURE;

  zero(icmp_message, icmp_msg_len);

  // strict alias exception
  strncpy((char *)icmp_message, MSG, icmp_msg_len);

  icmp_t *pkt = mkicmp(echo, icmp_message, icmp_msg_len);

  if (pkt == NULL)
    return EXIT_FAILURE;

  // showicmp(pkt);

  // icmp byte stream
  uint8_t *raw = evalicmp(pkt);

  if (raw == NULL)
    return EXIT_FAILURE;

  uint16_t size = sizeof(struct s_rawicmp) + pkt->size;
  printf("pkt byte strean: ");
  printhex(raw, size);
  free(pkt->data);
  free(pkt);

  return EXIT_SUCCESS;
}
