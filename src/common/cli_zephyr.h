/*
 * Helpers shared by the Zephyr wpa_cli and hostapd_cli glue
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef CLI_ZEPHYR_H
#define CLI_ZEPHYR_H

#include "utils/common.h"

/* The command arguments can hold a passphrase or a key, so log them only
 * when keys are allowed in the debug log.
 */
static inline void zephyr_cli_log_args(size_t argc, const char *argv[])
{
	if (wpa_debug_show_keys == 0) {
		return;
	}

	for (size_t i = 0; i < argc; i++) {
		wpa_printf(MSG_DEBUG, "argv[%zu]: %s", i, argv[i]);
	}
}

#endif /* CLI_ZEPHYR_H */
