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

/* Log a failed control interface command. The arguments can hold a
 * passphrase or a key, so print only the command name unless keys are
 * allowed in the debug log. The name ends at the first whitespace, as in
 * the argv splitting of the cli glue.
 */
static inline void zephyr_cli_log_cmd_error(const char *cmd, const char *what)
{
	size_t name_len = 0;

	while (cmd[name_len] != '\0' && !isspace((unsigned char)cmd[name_len])) {
		name_len++;
	}

	if (wpa_debug_show_keys != 0 || cmd[name_len] == '\0') {
		wpa_printf(MSG_ERROR, "'%s' command %s.", cmd, what);
	} else {
		wpa_printf(MSG_ERROR, "'%.*s [REMOVED]' command %s.",
			   (int)name_len, cmd, what);
	}
}

#endif /* CLI_ZEPHYR_H */
