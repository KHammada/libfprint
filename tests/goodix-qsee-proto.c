/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "drivers/goodixqsee/goodix-qsee-proto.h"

#include <assert.h>
#include <string.h>

static void put32 (uint8_t *p, uint32_t v) { memcpy (p, &v, 4); }
static uint32_t get32 (uint8_t *p) { uint32_t v; memcpy (&v, p, 4); return v; }

static void
test_redwood (void)
{
  const struct goodix_qsee_profile *p = goodix_qsee_get_profile (GOODIX_QSEE_PROFILE_REDWOOD);
  static uint8_t irq[327592], zero[327592];
  uint8_t body[GOODIX_QSEE_BODY_MAX], hat[GOODIX_QSEE_HAT_SIZE];
  struct goodix_qsee_irq_result result;
  static const uint8_t expected_hat[69] = {
    0,
    1, 2, 3, 4, 5, 6, 7, 8,
    1, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 1,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
  };

  assert (p->irq_size == 327592);
  goodix_qsee_prepare_irq (p, irq);
  assert (get32 (irq + 327013) == 0x02000000);
  assert (get32 (irq + 327060) == 512);
  assert (get32 (irq + 327580) == 1);
  put32 (irq + 327013, 0); put32 (irq + 327060, 0); put32 (irq + 327580, 0);
  assert (!memcmp (irq, zero, sizeof (irq)));

  put32 (irq + 8, 9); put32 (irq + 96, 0x80);
  put32 (irq + 326852, 0xabcdef01); put32 (irq + 326856, 4);
  goodix_qsee_parse_irq (p, irq, &result);
  assert (result.state == 9 && result.mask == 0x80 && result.status == 0);
  assert (result.group_id == 0 && result.finger_id == 0xabcdef01);
  assert (result.samples_remaining == 4);

  /* match: nothing to resend */
  assert (!goodix_qsee_irq_resend (p, irq));
  /* finger down at step 2: resent unchanged */
  put32 (irq + 96, 0x2); put32 (irq + 327580, 2); put32 (irq + 327584, 5);
  assert (goodix_qsee_irq_resend (p, irq));
  assert (get32 (irq + 327580) == 2 && get32 (irq + 327584) == 5);
  put32 (irq + 327580, 1);
  assert (!goodix_qsee_irq_resend (p, irq));
  /* 1064: step 2, the two following words cleared */
  put32 (irq + 96, 0x80); put32 (irq + 12, 1064);
  put32 (irq + 327580, 7); put32 (irq + 327584, 5); put32 (irq + 327588, 6);
  assert (goodix_qsee_irq_resend (p, irq));
  assert (get32 (irq + 327580) == 2);
  assert (get32 (irq + 327584) == 0 && get32 (irq + 327588) == 0);
  put32 (irq + 12, 1006);
  assert (!goodix_qsee_irq_resend (p, irq));

  assert (p->finish_size == 120);
  goodix_qsee_build_finish (p, body, irq, 3, 0x11223344);
  {
    uint8_t expected[120] = {0};
    put32 (expected + 100, 2); put32 (expected + 104, 0x80);
    put32 (expected + 108, 3); put32 (expected + 112, 0x11223344);
    assert (!memcmp (body, expected, sizeof (expected)));
  }

  goodix_qsee_build_redwood_hat (hat, 0x0807060504030201ull, 0x1112131415161718ull);
  assert (!memcmp (hat, expected_hat, sizeof (expected_hat)));
  assert (p->enroll_size == 176);
  goodix_qsee_build_enroll (p, body, 0, hat);
  assert (!memcmp (body, zero, 106));
  assert (!memcmp (body + 106, expected_hat, 69) && body[175] == 0);

  assert (p->set_group_size == 612);
  goodix_qsee_build_set_group (p, body, 3);
  assert (get32 (body + 96) == 3);
  assert (!strcmp ((char *) body + 100, "/data/vendor_de/0/fpdata"));
}

int
main (void)
{
  const struct goodix_qsee_profile *v1 = goodix_qsee_get_profile (GOODIX_QSEE_PROFILE_V1);
  uint8_t enumerate[184] = {0};
  static uint8_t irq[327624];
  uint8_t response[GOODIX_QSEE_RESPONSE_SIZE] = {0};
  uint8_t enroll[180], hat[GOODIX_QSEE_HAT_SIZE] = {0};
  struct goodix_qsee_finger fingers[GOODIX_QSEE_ENUMERATE_MAX];
  struct goodix_qsee_irq_result result;
  bool mismatch;

  put32 (response, GOODIX_QSEE_TOO_FAST);
  assert (goodix_qsee_parse_response_status (response) == GOODIX_QSEE_TOO_FAST);
  put32 (response + 4, 1);
  assert (goodix_qsee_parse_response_status (response) == GOODIX_QSEE_TA_DEAD);

  put32 (enumerate + 100, 2);
  put32 (enumerate + 104, 3); put32 (enumerate + 144, 0x1234);
  put32 (enumerate + 112, 4); put32 (enumerate + 152, 0x5678);
  assert (goodix_qsee_parse_enumerate (v1, enumerate, fingers, &mismatch) == 2);
  assert (!mismatch && fingers[0].group_id == 3 && fingers[1].finger_id == 0x5678);

  goodix_qsee_prepare_irq (v1, irq);
  assert (get32 (irq + 327049) == 0x02000000 && get32 (irq + 327616) == 1);
  put32 (irq + 12, GOODIX_QSEE_TOO_FAST); put32 (irq + 100, 1u << 7);
  put32 (irq + 0x4fce8, 0xabcdef01); put32 (irq + 0x4fcec, 4);
  goodix_qsee_parse_irq (v1, irq, &result);
  assert (result.status == GOODIX_QSEE_TOO_FAST && result.finger_id == 0xabcdef01 && result.samples_remaining == 4);

  put32 (hat + 1, 0x44332211);
  goodix_qsee_build_enroll (v1, enroll, 7, hat);
  assert (get32 (enroll + 100) == 7 && !memcmp (enroll + 110, hat, sizeof (hat)));
  test_redwood ();
  return 0;
}
