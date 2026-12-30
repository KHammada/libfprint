/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GOODIX_QSEE_PROFILE_V1 1u
#define GOODIX_QSEE_GROUP_DEFAULT 0u
#define GOODIX_QSEE_PROFILE_REDWOOD 2u
/* Large enough for every command body except IRQ and GET_DEV_INFO. */
#define GOODIX_QSEE_BODY_MAX 612u
#define GOODIX_QSEE_ENUMERATE_MAX 10u
#define GOODIX_QSEE_HAT_SIZE 69u
#define GOODIX_QSEE_RESPONSE_SIZE 8u

enum goodix_qsee_status {
  GOODIX_QSEE_SUCCESS = 0,
  GOODIX_QSEE_NOT_MATCH = 1006,
  GOODIX_QSEE_ACQUIRED_PARTIAL = 1011,
  GOODIX_QSEE_IMAGER_DIRTY_1012 = 1012,
  GOODIX_QSEE_DUPLICATE_FINGER = 1013,
  GOODIX_QSEE_DUPLICATE_AREA = 1045,
  GOODIX_QSEE_IMAGER_DIRTY_1052 = 1052,
  GOODIX_QSEE_IMAGER_DIRTY_1058 = 1058,
  GOODIX_QSEE_ACQUIRED_PARTIAL_1060 = 1060,
  GOODIX_QSEE_FINGER_NOT_EXIST = 1047,
  GOODIX_QSEE_TA_DEAD = 1049,
  GOODIX_QSEE_UNTRUSTED_ENROLL = 1057,
  GOODIX_QSEE_MATCH_FAIL_AND_RETRY = 1064,
  GOODIX_QSEE_TOO_FAST = 1094,
  GOODIX_QSEE_IMAGER_DIRTY_1101 = 1101,
  GOODIX_QSEE_IMAGER_DIRTY_1104 = 1104,
  GOODIX_QSEE_TOO_SLOW = 1117,
};

/* Body sizes and offsets that differ between trusted application builds. */
struct goodix_qsee_profile {
  uint32_t id;
  uint32_t enroll_stages;
  uint32_t enroll_seconds;
  /* First argument word: group, finger-list count and IRQ mask live here. */
  uint32_t base;
  uint32_t challenge;
  size_t detect_size, init_size, init_finished_size, dev_info_size;
  size_t set_group_size, pre_enroll_size, enroll_size, authenticate_size;
  size_t cancel_size, save_size, remove_size, auth_id_size;
  size_t enumerate_size, finish_size;
  size_t irq_size, irq_ctrl_mode, irq_ctrl_size, irq_step, irq_finger;
  const char *group_dir;
};

const struct goodix_qsee_profile *goodix_qsee_get_profile (uint32_t id);

uint32_t goodix_qsee_parse_response_status (const uint8_t response[GOODIX_QSEE_RESPONSE_SIZE]);

struct goodix_qsee_finger {
  uint32_t group_id;
  uint32_t finger_id;
};

struct goodix_qsee_irq_result {
  uint32_t status;
  uint32_t mask;
  uint32_t operation;
  uint32_t group_id;
  uint32_t finger_id;
  uint32_t samples_remaining;
  uint32_t state;
};

size_t goodix_qsee_parse_enumerate (const struct goodix_qsee_profile *profile,
                                    const uint8_t *payload,
                                    struct goodix_qsee_finger out[GOODIX_QSEE_ENUMERATE_MAX],
                                    bool *count_mismatch);
void goodix_qsee_prepare_irq (const struct goodix_qsee_profile *profile,
                              uint8_t *payload);
void goodix_qsee_parse_irq (const struct goodix_qsee_profile *profile,
                            const uint8_t *payload,
                            struct goodix_qsee_irq_result *out);
/* Redwood only: true if this reply has to be sent back as the next request. */
bool goodix_qsee_irq_resend (const struct goodix_qsee_profile *profile,
                             uint8_t *payload);
void goodix_qsee_build_set_group (const struct goodix_qsee_profile *profile,
                                  uint8_t *payload, uint32_t group_id);
void goodix_qsee_build_redwood_hat (uint8_t hat[GOODIX_QSEE_HAT_SIZE],
                                    uint64_t challenge, uint64_t milliseconds);
void goodix_qsee_build_enroll (const struct goodix_qsee_profile *profile,
                               uint8_t *payload, uint32_t group_id,
                               const uint8_t hat[GOODIX_QSEE_HAT_SIZE]);
void goodix_qsee_build_finger_command (const struct goodix_qsee_profile *profile,
                                       uint8_t *payload, size_t size,
                                       uint32_t group_id, uint32_t finger_id);
void goodix_qsee_build_finish (const struct goodix_qsee_profile *profile,
                               uint8_t *payload, const uint8_t *irq,
                               uint32_t group_id, uint32_t finger_id);
