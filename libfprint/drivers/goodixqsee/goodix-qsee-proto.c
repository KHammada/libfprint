/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "goodix-qsee-proto.h"

#include <string.h>

static uint32_t
get32 (const uint8_t *p)
{
  uint32_t value;
  memcpy (&value, p, sizeof (value));
  return value;
}

static void
put32 (uint8_t *p, uint32_t value)
{
  memcpy (p, &value, sizeof (value));
}

static const struct goodix_qsee_profile profiles[] = {
  {
    .id = GOODIX_QSEE_PROFILE_V1, .enroll_stages = 25, .enroll_seconds = 120,
    .base = 100, .challenge = 104,
    .detect_size = 520, .init_size = 348, .init_finished_size = 104,
    .dev_info_size = 5500,
    .set_group_size = 104, .pre_enroll_size = 112, .enroll_size = 180,
    .authenticate_size = 112, .cancel_size = 104, .save_size = 112,
    .remove_size = 112, .auth_id_size = 112, .enumerate_size = 184,
    .finish_size = 124,
    .irq_size = 327624, .irq_ctrl_mode = 327049, .irq_ctrl_size = 327096,
    .irq_step = 327616, .irq_finger = 0x4fce8,
  },
  {
    .id = GOODIX_QSEE_PROFILE_REDWOOD, .enroll_stages = 26, .enroll_seconds = 600,
    .base = 96, .challenge = 96,
    .detect_size = 544, .init_size = 344, .init_finished_size = 100,
    .dev_info_size = 5496,
    .set_group_size = 612, .pre_enroll_size = 104, .enroll_size = 176,
    .authenticate_size = 120, .cancel_size = 100, .save_size = 108,
    .remove_size = 192, .auth_id_size = 104, .enumerate_size = 180,
    .finish_size = 120,
    .irq_size = 327592, .irq_ctrl_mode = 327013, .irq_ctrl_size = 327060,
    .irq_step = 327580, .irq_finger = 326852,
    .group_dir = "/data/vendor_de/0/fpdata",
  },
};

const struct goodix_qsee_profile *
goodix_qsee_get_profile (uint32_t id)
{
  size_t i;

  for (i = 0; i < sizeof (profiles) / sizeof (profiles[0]); i++)
    if (profiles[i].id == id)
      return &profiles[i];
  return NULL;
}

uint32_t
goodix_qsee_parse_response_status (const uint8_t response[GOODIX_QSEE_RESPONSE_SIZE])
{
  if (get32 (response + 4))
    return GOODIX_QSEE_TA_DEAD;

  return get32 (response);
}

size_t
goodix_qsee_parse_enumerate (const struct goodix_qsee_profile *profile,
                             const uint8_t *payload,
                             struct goodix_qsee_finger out[GOODIX_QSEE_ENUMERATE_MAX],
                             bool *count_mismatch)
{
  uint32_t declared = get32 (payload + profile->base);
  size_t i, count = 0;

  for (i = 0; i < GOODIX_QSEE_ENUMERATE_MAX; i++)
    {
      uint32_t finger = get32 (payload + profile->base + 44 + 4 * i);
      if (!finger)
        continue;
      out[count].group_id = get32 (payload + profile->base + 4 + 4 * i);
      out[count].finger_id = finger;
      count++;
    }
  if (count_mismatch)
    *count_mismatch = declared != count;
  return count;
}

void
goodix_qsee_prepare_irq (const struct goodix_qsee_profile *profile,
                         uint8_t *payload)
{
  put32 (payload + profile->irq_ctrl_mode, 0x02000000);
  put32 (payload + profile->irq_ctrl_size, 512);
  put32 (payload + profile->irq_step, 1);
}

void
goodix_qsee_parse_irq (const struct goodix_qsee_profile *profile,
                       const uint8_t *payload,
                       struct goodix_qsee_irq_result *out)
{
  out->state = get32 (payload + 8);
  out->status = get32 (payload + 12);
  out->mask = get32 (payload + profile->base);
  out->operation = get32 (payload + profile->base + 4);
  /* The redwood reply carries no group; only the default group is used. */
  out->group_id = profile->id == GOODIX_QSEE_PROFILE_V1 ?
                  get32 (payload + profile->irq_finger - 4) :
                  GOODIX_QSEE_GROUP_DEFAULT;
  out->finger_id = get32 (payload + profile->irq_finger);
  out->samples_remaining = get32 (payload + profile->irq_finger + 4);
}

bool
goodix_qsee_irq_resend (const struct goodix_qsee_profile *profile,
                        uint8_t *payload)
{
  uint32_t mask = get32 (payload + profile->base);

  if ((mask & (1u << 7)) &&
      get32 (payload + 12) == GOODIX_QSEE_MATCH_FAIL_AND_RETRY)
    {
      put32 (payload + profile->irq_step, 2);
      put32 (payload + profile->irq_step + 4, 0);
      put32 (payload + profile->irq_step + 8, 0);
      return true;
    }
  /* Finger down at step 2: sending the reply back returns the image. */
  return (mask & (1u << 1)) && get32 (payload + profile->irq_step) == 2;
}

void
goodix_qsee_build_set_group (const struct goodix_qsee_profile *profile,
                             uint8_t *payload, uint32_t group_id)
{
  memset (payload, 0, profile->set_group_size);
  put32 (payload + profile->base, group_id);
  if (profile->group_dir)
    memcpy (payload + profile->base + 4, profile->group_dir,
            strlen (profile->group_dir) + 1);
}

/* hw_auth_token_t with a zero HMAC, which the redwood TA does not check. */
void
goodix_qsee_build_redwood_hat (uint8_t hat[GOODIX_QSEE_HAT_SIZE],
                               uint64_t challenge, uint64_t milliseconds)
{
  uint64_t user_id = 1;
  int i;

  memset (hat, 0, GOODIX_QSEE_HAT_SIZE);
  memcpy (hat + 1, &challenge, sizeof (challenge));
  memcpy (hat + 9, &user_id, sizeof (user_id));
  /* authenticator type and timestamp are big-endian */
  hat[28] = 1;
  for (i = 0; i < 8; i++)
    hat[29 + i] = milliseconds >> (56 - 8 * i);
}

void
goodix_qsee_build_enroll (const struct goodix_qsee_profile *profile,
                          uint8_t *payload, uint32_t group_id,
                          const uint8_t hat[GOODIX_QSEE_HAT_SIZE])
{
  memset (payload, 0, profile->enroll_size);
  put32 (payload + profile->base, group_id);
  memcpy (payload + profile->base + 10, hat, GOODIX_QSEE_HAT_SIZE);
}

/* SAVE and REMOVE */
void
goodix_qsee_build_finger_command (const struct goodix_qsee_profile *profile,
                                  uint8_t *payload, size_t size,
                                  uint32_t group_id, uint32_t finger_id)
{
  memset (payload, 0, size);
  put32 (payload + profile->base, group_id);
  put32 (payload + profile->base + 4, finger_id);
}

void
goodix_qsee_build_finish (const struct goodix_qsee_profile *profile,
                          uint8_t *payload, const uint8_t *irq,
                          uint32_t group_id, uint32_t finger_id)
{
  int i;

  memset (payload, 0, profile->finish_size);
  if (profile->id == GOODIX_QSEE_PROFILE_REDWOOD)
    {
      /* Constants sent by the HAL after every traced match. */
      put32 (payload + 100, 2);
      put32 (payload + 104, 0x80);
      put32 (payload + 108, group_id);
      put32 (payload + 112, finger_id);
      return;
    }
  /* V1 echoes two IRQ words byte-swapped, then the matched group and finger. */
  for (i = 0; i < 4; i++)
    {
      payload[104 + i] = irq[100 + 3 - i];
      payload[108 + i] = irq[104 + 3 - i];
    }
  memcpy (payload + 112, irq + profile->irq_finger - 4, 8);
}
