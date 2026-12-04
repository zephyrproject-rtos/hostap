/*
 * Driver interaction with Zephyr WLAN device drivers.
 * Copyright (c) 2023, Nordic Semiconductor
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */
#include <zephyr/kernel.h>

#include "includes.h"
#include "utils/common.h"
#include "eloop.h"
#include "driver_zephyr.h"
#include "supp_main.h"
#include "common/ieee802_11_common.h"

#ifdef CONFIG_AP
#include "l2_packet/l2_packet.h"
#endif /* CONFIG_AP */

/* Zephyr drivers have a timeout of 30s wait for them to handle the cleanup */
/* TODO: The timeout should be retrieved from the driver to keep it generic */
#define SCAN_TIMEOUT 35
#define GET_WIPHY_TIMEOUT 10
#define COOKIE_RESP_EVENT_TIMEOUT 5000

int wpa_drv_zep_send_mlme(void *priv, const u8 *data, size_t data_len, int noack,
	unsigned int freq, const u16 *csa_offs, size_t csa_offs_len, int no_encrypt,
	unsigned int wait, int link_id);

const struct zep_wpa_supp_dev_ops *get_dev_ops(const struct device *dev)
{
	struct net_wifi_mgmt_offload *api;

	api = (struct net_wifi_mgmt_offload *)dev->api;

	return api->wifi_drv_ops;
}

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
void hostapd_event_wrapper(void *ctx, enum wpa_event_type event, union wpa_event_data *data)
{
	struct wpa_supplicant_event_msg msg = { 0 };

	msg.hostapd = 1;
	msg.ctx   = ctx;
	msg.event = event;
	if (data) {
		msg.data = os_zalloc(sizeof(*data));
		if (!msg.data) {
			wpa_printf(MSG_ERROR, "Failed to allocate data for event: %d", event);
			return;
		}
		os_memcpy(msg.data, data, sizeof(*data));
		if (event == EVENT_TX_STATUS) {
			union wpa_event_data *data_tmp = msg.data;
			const struct ieee80211_hdr *hdr;

			if (data->tx_status.data) {
				char *frame = os_zalloc(data->tx_status.data_len);

				if (!frame) {
					wpa_printf(MSG_ERROR, "%s:%d Failed to alloc %zu bytes\n", __func__,
								__LINE__, data->tx_status.data_len);
					os_free(msg.data);
					return;
				}

				os_memcpy(frame, data->tx_status.data, data->tx_status.data_len);
				data_tmp->tx_status.data = frame;
				hdr = (const struct ieee80211_hdr *) frame;
				data_tmp->tx_status.dst = hdr->addr1;
			}
		} else if (event == EVENT_RX_MGMT) {
			union wpa_event_data *data_tmp = msg.data;

			if (data->rx_mgmt.frame) {
				char *frame = os_zalloc(data->rx_mgmt.frame_len);

				if (!frame) {
					wpa_printf(MSG_ERROR, "%s:%d Failed to alloc %zu bytes\n",
						__func__, __LINE__, data->rx_mgmt.frame_len);
					os_free(msg.data);
					return;
				}

				os_memcpy(frame, data->rx_mgmt.frame, data->rx_mgmt.frame_len);
				data_tmp->rx_mgmt.frame = frame;
			}
		}
	}
	zephyr_wifi_send_event(&msg);
}
#endif

void wpa_supplicant_event_wrapper(void *ctx,
				enum wpa_event_type event,
				union wpa_event_data *data)
{
	struct wpa_supplicant_event_msg msg = { 0 };

	msg.ctx = ctx;
	msg.event = event;
	if (data) {
		msg.data = os_zalloc(sizeof(*data));
		if (!msg.data) {
			wpa_printf(MSG_ERROR, "Failed to allocated for event: %d", event);
			return;
		}
		os_memcpy(msg.data, data, sizeof(*data));
		/* Handle deep copy for some event data */
		if (event == EVENT_AUTH) {
			union wpa_event_data *data_tmp = msg.data;

			if (data->auth.ies) {
				char *ies = os_zalloc(data->auth.ies_len);

				if (!ies) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc ies %zu bytes\n",
					  __func__, __LINE__, event, data->auth.ies_len);
					os_free(msg.data);
					return;
				}

				os_memcpy(ies, data->auth.ies, data->auth.ies_len);
				data_tmp->auth.ies = ies;
			}
		} else if (event == EVENT_RX_MGMT) {
			union wpa_event_data *data_tmp = msg.data;

			if (data->rx_mgmt.frame) {
				char *frame = os_zalloc(data->rx_mgmt.frame_len);

				if (!frame) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc frame %zu bytes\n",
					  __func__, __LINE__, event, data->rx_mgmt.frame_len);
					os_free(msg.data);
					return;
				}

				os_memcpy(frame, data->rx_mgmt.frame, data->rx_mgmt.frame_len);
				data_tmp->rx_mgmt.frame = frame;
			}
		} else if (event == EVENT_TX_STATUS) {
			union wpa_event_data *data_tmp = msg.data;
			const struct ieee80211_hdr *hdr;

			if (data->tx_status.data) {
				char *frame = os_zalloc(data->tx_status.data_len);

				if (!frame) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc frame %zu bytes\n",
					  __func__, __LINE__, event, data->tx_status.data_len);
					os_free(msg.data);
					return;
				}

				os_memcpy(frame, data->tx_status.data, data->tx_status.data_len);
				data_tmp->tx_status.data = frame;
				hdr = (const struct ieee80211_hdr *) frame;
				data_tmp->tx_status.dst = hdr->addr1;
			}
		} else if (event == EVENT_ASSOC) {
			union wpa_event_data *data_tmp = msg.data;
			char *addr = os_zalloc(ETH_ALEN);

			if (!addr) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc addr %d bytes\n",
				  __func__, __LINE__, event, ETH_ALEN);
				os_free(msg.data);
				return;
			}

			os_memcpy(addr, data->assoc_info.addr, ETH_ALEN);
			data_tmp->assoc_info.addr = addr;

			if (data->assoc_info.req_ies) {
				char *req_ies = os_zalloc(data->assoc_info.req_ies_len);

				if (!req_ies) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc req_ies %zu bytes\n",
					  __func__, __LINE__, event, data->assoc_info.req_ies_len);
					os_free(msg.data);
					os_free(addr);
					return;
				}

				os_memcpy(req_ies, data->assoc_info.req_ies,
						  data->assoc_info.req_ies_len);
				data_tmp->assoc_info.req_ies = req_ies;
			}
			if (data->assoc_info.resp_ies) {
				char *resp_ies = os_zalloc(data->assoc_info.resp_ies_len);

				if (!resp_ies) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc resp_ies %zu bytes\n",
					  __func__, __LINE__, event, data->assoc_info.resp_ies_len);
					os_free(msg.data);
					os_free(addr);
					if (data_tmp->assoc_info.req_ies)
						os_free((void *)(data_tmp->assoc_info.req_ies));
					return;
				}

				os_memcpy(resp_ies, data->assoc_info.resp_ies,
						  data->assoc_info.resp_ies_len);
				data_tmp->assoc_info.resp_ies = resp_ies;
			}
			if (data->assoc_info.resp_frame) {
				char *resp_frame = os_zalloc(data->assoc_info.resp_frame_len);

				if (!resp_frame) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc resp_frame %zu bytes\n",
					  __func__, __LINE__, event, data->assoc_info.resp_frame_len);
					os_free(msg.data);
					os_free(addr);
					if (data_tmp->assoc_info.req_ies)
						os_free((void *)(data_tmp->assoc_info.req_ies));
					if (data_tmp->assoc_info.resp_ies)
						os_free((void *)(data_tmp->assoc_info.resp_ies));
					return;
				}

				os_memcpy(resp_frame, data->assoc_info.resp_frame,
						  data->assoc_info.resp_frame_len);
				data_tmp->assoc_info.resp_frame = resp_frame;
			}
		} else if (event == EVENT_ASSOC_REJECT) {
			union wpa_event_data *data_tmp = msg.data;
			char *bssid = os_zalloc(ETH_ALEN);

			if (!bssid) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc bssid %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				return;
			}

			os_memcpy(bssid, data->assoc_reject.bssid, ETH_ALEN);
			data_tmp->assoc_reject.bssid = bssid;

			if (data->assoc_reject.resp_ies) {
				char *resp_ies = os_zalloc(data->assoc_reject.resp_ies_len);

				if (!resp_ies) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc resp_ies %zu bytes\n",
					  __func__, __LINE__,  event, data->assoc_reject.resp_ies_len);
					os_free(msg.data);
					os_free(bssid);
					return;
				}

				os_memcpy(resp_ies, data->assoc_reject.resp_ies,
						  data->assoc_reject.resp_ies_len);
				data_tmp->assoc_reject.resp_ies = resp_ies;
			}
		} else if (event == EVENT_DEAUTH) {
			union wpa_event_data *data_tmp = msg.data;
			char *sa = os_zalloc(ETH_ALEN);

			if (!sa) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc sa %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				return;
			}

			os_memcpy(sa, data->deauth_info.addr, ETH_ALEN);
			data_tmp->deauth_info.addr = sa;
			if (data->deauth_info.ie) {
				char *ie = os_zalloc(data->deauth_info.ie_len);

				if (!ie) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc ie %zu bytes\n",
					  __func__, __LINE__,  event, data->deauth_info.ie_len);
					os_free(msg.data);
					os_free(sa);
					return;
				}

				os_memcpy(ie, data->deauth_info.ie, data->deauth_info.ie_len);
				data_tmp->deauth_info.ie = ie;
			}
		} else if (event == EVENT_DISASSOC) {
			union wpa_event_data *data_tmp = msg.data;
			char *sa = os_zalloc(ETH_ALEN);

			if (!sa) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc sa %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				return;
			}

			os_memcpy(sa, data->disassoc_info.addr, ETH_ALEN);
			data_tmp->disassoc_info.addr = sa;
			if (data->disassoc_info.ie) {
				char *ie = os_zalloc(data->disassoc_info.ie_len);

				if (!ie) {
					wpa_printf(MSG_ERROR,
					  "%s:%d event %u Failed to alloc ie %zu bytes\n",
					  __func__, __LINE__,  event, data->disassoc_info.ie_len);
					os_free(msg.data);
					os_free(sa);
					return;
				}

				os_memcpy(ie, data->disassoc_info.ie, data->disassoc_info.ie_len);
				data_tmp->disassoc_info.ie = ie;
			}
		} else if (event == EVENT_UNPROT_DEAUTH) {
			union wpa_event_data *data_tmp = msg.data;
			char *sa = os_zalloc(ETH_ALEN);
			char *da = os_zalloc(ETH_ALEN);

			if (!sa) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc sa %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				if (da)
					os_free(da);
				return;
			}

			if (!da) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc da %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				if (sa)
					os_free(sa);
				return;
			}
			os_memcpy(sa, data->unprot_deauth.sa, ETH_ALEN);
			data_tmp->unprot_deauth.sa = sa;
			os_memcpy(da, data->unprot_deauth.da, ETH_ALEN);
			data_tmp->unprot_deauth.da = da;
		}  else if (event == EVENT_UNPROT_DISASSOC) {
			union wpa_event_data *data_tmp = msg.data;
			char *sa = os_zalloc(ETH_ALEN);
			char *da = os_zalloc(ETH_ALEN);

			if (!sa) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc sa %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				if (da)
					os_free(da);
				return;
			}

			if (!da) {
				wpa_printf(MSG_ERROR,
				  "%s:%d event %u Failed to alloc da %d bytes\n",
				  __func__, __LINE__,  event, ETH_ALEN);
				os_free(msg.data);
				if (sa)
					os_free(sa);
				return;
			}
			os_memcpy(sa, data->unprot_disassoc.sa, ETH_ALEN);
			data_tmp->unprot_disassoc.sa = sa;
			os_memcpy(da, data->unprot_disassoc.da, ETH_ALEN);
			data_tmp->unprot_disassoc.da = da;
		} else if (event == EVENT_NAN_CLUSTER_JOIN) {
			union wpa_event_data *data_tmp = msg.data;
			char *cluster_id;

			if (data->nan_cluster_join_info.bssid != NULL) {
				cluster_id = os_zalloc(ETH_ALEN);
				if (cluster_id == NULL) {
					wpa_printf(MSG_ERROR,
						   "%s: event %u failed to allocate cluster ID",
						   __func__, event);
					os_free(msg.data);
					return;
				}
				os_memcpy(cluster_id,
					  data->nan_cluster_join_info.bssid,
					  ETH_ALEN);
				data_tmp->nan_cluster_join_info.bssid =
					cluster_id;
			}
		}
	}

	zephyr_wifi_send_event(&msg);
}

void wpa_drv_zep_event_chan_list_changed(struct zep_drv_if_ctx *if_ctx, union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_CHANNEL_LIST_CHANGED, event);
	else
#endif
        wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
                EVENT_CHANNEL_LIST_CHANGED,
                event);
}

void wpa_drv_zep_event_mac_changed(struct zep_drv_if_ctx *if_ctx)
{
	if (!if_ctx) {
		wpa_printf(MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	const struct net_linkaddr *link_addr = NULL;

	if (if_ctx->hapd) {
		link_addr = net_if_get_link_addr(net_if_get_wifi_sap());
		os_memcpy(if_ctx->hapd->own_addr, link_addr->addr, link_addr->len);
	}
	else
#endif
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_INTERFACE_MAC_CHANGED,
			NULL);
}

static int wpa_drv_zep_abort_scan(void *priv,
				  u64 scan_cookie)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->scan_abort) {
		wpa_printf(MSG_ERROR, "%s: scan_abort op not supported", __func__);
		goto out;
	}

	ret = dev_ops->scan_abort(if_ctx->dev_priv);
out:
	return ret;
}


/**
 * wpa_drv_zep_scan_timeout - Scan timeout to report scan completion
 * @eloop_ctx: Driver private data
 * @timeout_ctx: ctx argument given to wpa_drv_zep_init()
 *
 * This function can be used as registered timeout when starting a scan to
 * generate a scan completed event if the driver does not report this.
 */
void wpa_drv_zep_scan_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct zep_drv_if_ctx *if_ctx = NULL;

	if_ctx = eloop_ctx;

	wpa_printf(MSG_ERROR,
		   "%s: Scan timeout - try to abort it",
		   __func__);

	if (wpa_drv_zep_abort_scan(if_ctx, 0) == 0) {
		return;
	}
}


void wpa_drv_zep_event_proc_scan_start(struct zep_drv_if_ctx *if_ctx)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_SCAN_STARTED,
			NULL);
}


void wpa_drv_zep_event_proc_scan_done(struct zep_drv_if_ctx *if_ctx,
				      union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	eloop_cancel_timeout(wpa_drv_zep_scan_timeout,
			     if_ctx,
			     if_ctx->supp_if_ctx);

	if_ctx->scan_res2_get_in_prog = false;
	k_sem_give(&if_ctx->drv_resp_sem);

	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_SCAN_RESULTS,
			event);
}


void wpa_drv_zep_event_proc_scan_res(struct zep_drv_if_ctx *if_ctx,
				     struct wpa_scan_res *r,
				     bool more_res)
{
	struct wpa_scan_res **tmp = NULL;
	size_t scan_res_len  = sizeof(struct wpa_scan_res) + r->ie_len + r->beacon_ie_len;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	if (!if_ctx->scan_res2)
		return;

	tmp = os_realloc_array(if_ctx->scan_res2->res,
			       if_ctx->scan_res2->num + 1,
			       sizeof(struct wpa_scan_res *));

	if (!tmp) {
		wpa_printf(MSG_ERROR, "%s: Failed to realloc scan result array", __func__);
		goto err;
	}

	struct wpa_scan_res *sr = os_zalloc(scan_res_len);
	if (!sr) {
		wpa_printf(MSG_ERROR, "%s: Failed to alloc scan results(%zu bytes)", __func__, scan_res_len);
		if_ctx->scan_res2->res = tmp;
		goto err;
	}

	os_memcpy(sr, r, scan_res_len);

	tmp[if_ctx->scan_res2->num++] = sr;

	if_ctx->scan_res2->res = tmp;

err:
	if (!more_res) {
		if_ctx->scan_res2_get_in_prog = false;
		k_sem_give(&if_ctx->drv_resp_sem);
	}
}

/**
 * wpa_drv_zep_event_proc_sched_scan_stopped - Process scheduled scan stopped event
 * @if_ctx: Interface context
 *
 * This function handles the scheduled scan stopped notification from the driver.
 */
void wpa_drv_zep_event_proc_sched_scan_stopped(struct zep_drv_if_ctx *if_ctx)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_SCHED_SCAN_STOPPED,
			NULL);
}

void wpa_drv_zep_event_proc_auth_resp(struct zep_drv_if_ctx *if_ctx,
				      union wpa_event_data *event)
{

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			     EVENT_AUTH,
			     event);
}


void wpa_drv_zep_event_proc_assoc_resp(struct zep_drv_if_ctx *if_ctx,
				       union wpa_event_data *event,
				       unsigned int status)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	if (status != WLAN_STATUS_SUCCESS) {
		if (if_ctx->ft_roaming) {
			if_ctx->ft_roaming = false;
		}
		if (if_ctx->roaming) {
		    if_ctx->roaming = false;
		}
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
				EVENT_ASSOC_REJECT,
				event);
	} else {
		if_ctx->associated = true;

		os_memcpy(if_ctx->bssid,
			  event->assoc_info.addr,
			  ETH_ALEN);

		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
				EVENT_ASSOC,
				event);
	}
}


void wpa_drv_zep_event_proc_deauth(struct zep_drv_if_ctx *if_ctx,
				union wpa_event_data *event, const struct ieee80211_mgmt *mgmt)
{
	const u8 *bssid = NULL;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	bssid = mgmt->bssid;

	if ((if_ctx->capa.flags & WPA_DRIVER_FLAGS_SME) &&
		!if_ctx->associated &&
		os_memcmp(bssid, if_ctx->auth_bssid, ETH_ALEN) != 0 &&
		os_memcmp(bssid, if_ctx->auth_attempt_bssid, ETH_ALEN) != 0 &&
		os_memcmp(bssid, if_ctx->prev_bssid, ETH_ALEN) == 0)
	{
		/*
		 * Avoid issues with some roaming cases where
		 * disconnection event for the old AP may show up after
		 * we have started connection with the new AP.
		 * In case of locally generated event clear
		 * ignore_next_local_deauth as well, to avoid next local
		 * deauth event be wrongly ignored.
		 */
		wpa_printf(MSG_DEBUG,
				   "nl80211: Ignore deauth/disassoc event from old AP " MACSTR " when already authenticating with " MACSTR,
				   MAC2STR(bssid),
				   MAC2STR(if_ctx->auth_attempt_bssid));
		return;
	}
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_DEAUTH,
			event);
}


void wpa_drv_zep_event_proc_disassoc(struct zep_drv_if_ctx *if_ctx,
				     union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_DISASSOC,
			event);
}

#if CONFIG_WIFI_NM_WPA_SUPPLICANT_NAN
static void wpa_drv_zep_event_proc_nan_cluster_join(
		struct zep_drv_if_ctx *if_ctx, const u8 *cluster_id,
		bool new_cluster)
{
	union wpa_event_data event;

	if ((if_ctx == NULL) || (cluster_id == NULL)) {
		wpa_printf(MSG_WARNING,
			   "%s: Missing NAN cluster event context/data",
			   __func__);
		return;
	}

	os_memset(&event, 0, sizeof(event));
	event.nan_cluster_join_info.bssid = cluster_id;
	event.nan_cluster_join_info.new_cluster = new_cluster;
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
				     EVENT_NAN_CLUSTER_JOIN, &event);
}

/**
 * is_nan_sdf_frame - Check if frame is a NAN Service Discovery Frame
 * @frame: Frame data
 * @len: Frame length
 *
 * Returns: true if frame is NAN SDF, false otherwise
 */
static bool is_nan_sdf_frame(const u8 *frame, size_t len)
{
	const u8 *payload = NULL;
	u32 vendor_type   = 0;

	/* Minimum length: MAC header (24) + Category (1) + PA (1) + OUI+Type (4) */
	if (len < 30) {
		return false;
	}

	payload = frame + 24;

	/* Check Category: Public Action (0x04) */
	if (payload[0] != WLAN_ACTION_PUBLIC) {
		return false;
	}

	/* Check Public Action: Vendor Specific (0x09) */
	if (payload[1] != WLAN_PA_VENDOR_SPECIFIC) {
		return false;
	}

	/* Check OUI + Type: NAN SDF (0x506f9a13) */
	vendor_type = WPA_GET_BE32(&payload[2]);
	return vendor_type == NAN_SDF_VENDOR_TYPE;
}
#endif /* CONFIG_WIFI_NM_WPA_SUPPLICANT_NAN */

static void wpa_drv_zep_event_mgmt_tx_status(struct zep_drv_if_ctx *if_ctx,
		const u8 *frame, size_t len, bool ack)
{
	union wpa_event_data event;
	const struct ieee80211_hdr *hdr;
	u16 fc;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_printf(MSG_DEBUG, "wpa_supp: Frame TX status event");

	hdr = (const struct ieee80211_hdr *) frame;
	fc = le_to_host16(hdr->frame_control);

	os_memset(&event, 0, sizeof(event));
	event.tx_status.type = WLAN_FC_GET_TYPE(fc);
	event.tx_status.stype = WLAN_FC_GET_STYPE(fc);
	event.tx_status.dst = hdr->addr1;
	event.tx_status.data = frame;
	event.tx_status.data_len = len;
	event.tx_status.ack = ack;

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_TX_STATUS, &event);
	else
#endif
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_TX_STATUS,
			&event);

#if CONFIG_WIFI_NM_WPA_SUPPLICANT_NAN
	struct wpa_supplicant *wpa_s = if_ctx->supp_if_ctx;

	if (wpa_s && is_nan_sdf_frame(frame, len)) {
		wpa_printf(MSG_DEBUG, "NAN: Sending EVENT_TX_WAIT_EXPIRE");
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
				EVENT_TX_WAIT_EXPIRE,
				NULL);
	}
#endif
}

static void wpa_drv_zep_event_proc_unprot_deauth(struct zep_drv_if_ctx *if_ctx,
						 union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_UNPROT_DEAUTH,
			event);
}

static void wpa_drv_zep_event_proc_unprot_disassoc(struct zep_drv_if_ctx *if_ctx,
						   union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_UNPROT_DISASSOC,
			event);
}

struct phy_info_arg {
	u16 *num_modes;
	struct hostapd_hw_modes *modes;
	int last_mode, last_chan_idx;
	int failed;
	u8 dfs_domain;
};

static void phy_info_freq_cfg(struct hostapd_hw_modes *mode,
		struct hostapd_channel_data *chan,
		struct wpa_supp_event_channel *chnl_info)
{
	u8 channel = 0;

	chan->freq = chnl_info->center_frequency;
	chan->flag = 0;
	chan->allowed_bw = ~0;
	chan->dfs_cac_ms = 0;
	chan->max_tx_power = chnl_info->wpa_supp_max_power;

	if (ieee80211_freq_to_chan(chan->freq, &channel) != NUM_HOSTAPD_MODES) {
		chan->chan = channel;
	}

	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_DISABLED)
		chan->flag |= HOSTAPD_CHAN_DISABLED;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_IR)
		chan->flag |= HOSTAPD_CHAN_NO_IR;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_RADAR)
		chan->flag |= HOSTAPD_CHAN_RADAR;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_INDOOR_ONLY)
		chan->flag |= HOSTAPD_CHAN_INDOOR_ONLY;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_GO_CONCURRENT)
		chan->flag |= HOSTAPD_CHAN_GO_CONCURRENT;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_10MHZ)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_10;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_20MHZ)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_20;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_HT40_PLUS)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_40P;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_HT40_MINUS)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_40M;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_80MHZ)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_80;
	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_FLAG_FREQUENCY_ATTR_NO_160MHZ)
		chan->allowed_bw &= ~HOSTAPD_CHAN_WIDTH_160;

	if (mode->ht_capab & HT_CAP_INFO_SUPP_CHANNEL_WIDTH_SET) {
		if (chan->allowed_bw & HOSTAPD_CHAN_WIDTH_40P)
			chan->flag |= HOSTAPD_CHAN_HT40 | HOSTAPD_CHAN_HT40PLUS;
		if (chan->allowed_bw & HOSTAPD_CHAN_WIDTH_40M)
			chan->flag |= HOSTAPD_CHAN_HT40 | HOSTAPD_CHAN_HT40MINUS;
	}

	/* mode->mode is set later during postprocessing. */
	if (is_6ghz_freq(chan->freq) ||
	    (chan->freq > 4000 && mode->vht_capab)) {
		if (chan->allowed_bw & HOSTAPD_CHAN_WIDTH_80)
			chan->flag |= HOSTAPD_CHAN_VHT_80MHZ_SUBCHANNEL;
		if (chan->allowed_bw & HOSTAPD_CHAN_WIDTH_160)
			chan->flag |= HOSTAPD_CHAN_VHT_80MHZ_SUBCHANNEL |
				      HOSTAPD_CHAN_VHT_160MHZ_SUBCHANNEL;
	}

	if (chnl_info->wpa_supp_flags & WPA_SUPP_CHAN_DFS_CAC_TIME_VALID) {
		chan->dfs_cac_ms = (chnl_info->wpa_supp_time);
	}

	/* Other elements are not present */
	chan->wmm_rules_valid = 0;
	chan->wmm_rules_valid = 0;
}


static int phy_info_freqs_cfg(struct phy_info_arg *phy_info,
		struct hostapd_hw_modes *mode,
		struct wpa_supp_event_supported_band *band_info)
{
	int new_channels = 0;
	struct hostapd_channel_data *channel = NULL;
	int idx;

	if (!phy_info || !mode || !band_info)
		return -1;

	new_channels = band_info->wpa_supp_n_channels;
	if (!new_channels)
		return 0;

	channel = os_realloc_array(mode->channels,
			mode->num_channels + new_channels,
			sizeof(struct hostapd_channel_data));
	if (!channel)
		return -1;

	os_memset(channel, 0, (mode->num_channels + new_channels) * sizeof(*channel));

	mode->channels = channel;
	mode->num_channels += new_channels;

	idx = phy_info->last_chan_idx;

	for (int i = 0; i < new_channels; i++) {
		phy_info_freq_cfg(mode, &mode->channels[idx], &band_info->channels[i]);
		idx++;
	}

	phy_info->last_chan_idx = idx;

	return 0;
}

static int phy_info_rates_cfg(struct hostapd_hw_modes *mode,
		struct wpa_supp_event_supported_band *band_info)
{
	int idx;

	if (!mode || !band_info)
		return -1;

	mode->num_rates = band_info->wpa_supp_n_bitrates;
	if (!mode->num_rates)
		return 0;

	mode->rates = os_calloc(mode->num_rates, sizeof(int));
	if (!mode->rates)
		return -1;

	idx = 0;

	for (int i = 0; i < mode->num_rates; i++) {
		if (!band_info->bitrates[i].wpa_supp_bitrate)
			continue;
		mode->rates[idx] = band_info->bitrates[i].wpa_supp_bitrate;
		idx++;
	}

	return 0;
}



static void phy_info_ht_capa_cfg(struct hostapd_hw_modes *mode, u16 capa,
		u8 ampdu_factor,
		u8 ampdu_density,
		struct wpa_supp_event_mcs_info *mcs_set)
{
	if (capa)
		mode->ht_capab = (capa);

	if (ampdu_factor)
		mode->a_mpdu_params |= (ampdu_factor) & WPA_SUPP_AMPDU_FACTOR_MASK;

	if (ampdu_density)
		mode->a_mpdu_params |= (ampdu_density) << WPA_SUPP_AMPDU_DENSITY_SHIFT;

	if (mcs_set) {
		os_memcpy(mode->mcs_set, mcs_set, sizeof(*mcs_set));
	}

}

static void phy_info_vht_capa_cfg(struct hostapd_hw_modes *mode,
		unsigned int capa,
		struct wpa_supp_event_vht_mcs_info *vht_mcs_set)
{
	if (capa)
		mode->vht_capab = (capa);

	if (vht_mcs_set) {
		os_memcpy(mode->vht_mcs_set, vht_mcs_set, 8);
	}
}

static void phy_info_he_capa_cfg(struct hostapd_hw_modes *mode,
				 struct wpa_supp_event_sta_he_cap *he)
{
	mode->he_capab[IEEE80211_MODE_AP].he_supported = he->wpa_supp_he_supported;
	memcpy(mode->he_capab[IEEE80211_MODE_AP].phy_cap, he->phy_cap, HE_MAX_PHY_CAPAB_SIZE);
	memcpy(mode->he_capab[IEEE80211_MODE_AP].mac_cap, he->mac_cap, HE_MAX_MAC_CAPAB_SIZE);
	memcpy(mode->he_capab[IEEE80211_MODE_AP].mcs, he->mcs, HE_MAX_MCS_CAPAB_SIZE);
	memcpy(mode->he_capab[IEEE80211_MODE_AP].ppet, he->ppet, HE_MAX_PPET_CAPAB_SIZE);
	mode->he_capab[IEEE80211_MODE_AP].he_6ghz_capa = he->he_6ghz_capa;
}

static int phy_info_band_cfg(struct phy_info_arg *phy_info,
		struct wpa_supp_event_supported_band *band_info)
{
	struct hostapd_hw_modes *mode;
	int ret;

	if (phy_info->last_mode != band_info->band) {
		mode = os_realloc_array(phy_info->modes,
				*phy_info->num_modes + 1,
				sizeof(*mode));
		if (!mode) {
			phy_info->failed = 1;
			return -1;
		}

		phy_info->modes = mode;

		mode = &phy_info->modes[*(phy_info->num_modes)];

		os_memset(mode, 0, sizeof(*mode));

		mode->mode = NUM_HOSTAPD_MODES;
		mode->flags = HOSTAPD_MODE_FLAG_HT_INFO_KNOWN |
			HOSTAPD_MODE_FLAG_VHT_INFO_KNOWN;

		/*
		 * Unsupported VHT MCS stream is defined as value 3, so the VHT
		 * MCS RX/TX map must be initialized with 0xffff to mark all 8
		 * possible streams as unsupported. This will be overridden if
		 * driver advertises VHT support.
		 */
		mode->vht_mcs_set[0] = 0xff;
		mode->vht_mcs_set[1] = 0xff;
		mode->vht_mcs_set[4] = 0xff;
		mode->vht_mcs_set[5] = 0xff;

		*(phy_info->num_modes) += 1;

		phy_info->last_mode = band_info->band;
		phy_info->last_chan_idx = 0;
	}
	else
		mode = &phy_info->modes[*(phy_info->num_modes) - 1];

	phy_info_ht_capa_cfg(mode, band_info->ht_cap.wpa_supp_cap,
			band_info->ht_cap.wpa_supp_ampdu_factor,
			band_info->ht_cap.wpa_supp_ampdu_density,
			&band_info->ht_cap.mcs);

	phy_info_vht_capa_cfg(mode, band_info->vht_cap.wpa_supp_cap,
			&band_info->vht_cap.vht_mcs);

	phy_info_he_capa_cfg(mode, &band_info->he_cap);

	ret = phy_info_freqs_cfg(phy_info, mode, band_info);

	if (ret == 0)
		ret = phy_info_rates_cfg(mode, band_info);

	if (ret != 0) {
		phy_info->failed = 1;
		return ret;
	}

	return 0;
}

static void wpa_drv_zep_event_get_wiphy(struct zep_drv_if_ctx *if_ctx, void *band_info)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
	k_mutex_lock(&if_ctx->phy_info_lock, K_FOREVER);
	if (!if_ctx->phy_info_arg) {
		wpa_printf(MSG_DEBUG, "%s: Dropping wiphy event, no request pending", __func__);
	} else if (!band_info) {
		/* Done with all bands */
		k_sem_give(&if_ctx->drv_resp_sem);
	} else {
		phy_info_band_cfg(if_ctx->phy_info_arg, band_info);
	}
	k_mutex_unlock(&if_ctx->phy_info_lock);
}

static int wpa_drv_register_frame(struct zep_drv_if_ctx *if_ctx,
		u16 type, const u8 *match, size_t match_len,
		bool multicast)
{
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = 0;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->register_frame) {
		/* Return success - this op is optional for drivers that
		 * receive mgmt frames through other mechanisms. */
		wpa_printf(MSG_DEBUG, "%s: register_frame op not supported", __func__);
		goto out;
	}

	ret = dev_ops->register_frame(if_ctx->dev_priv, type, match, match_len, false);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: register_frame op failed", __func__);
		goto out;
	}

	ret = 0;
out:
	return ret;
}

static int wpa_drv_register_action_frame(struct zep_drv_if_ctx *if_ctx,
		const u8 *match, size_t match_len)
{
	u16 type = (WLAN_FC_TYPE_MGMT << 2) | (WLAN_FC_STYPE_ACTION << 4);

	return wpa_drv_register_frame(if_ctx, type, match, match_len, false);
}

static int wpa_drv_mgmt_subscribe_non_ap(struct zep_drv_if_ctx *if_ctx)
{
	int ret = 0;

	/* WNM - BSS Transition Management Request */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *)"\x0a\x07", 2) < 0)
		ret = -1;

	/* WNM-Sleep Mode Response. Without this registration the RPU's
	 * cfg80211_rx_mgmt() finds no match, does not deliver the frame, and
	 * ieee80211_rx_h_action_return() bounces it back to the AP with the
	 * category MSB set (802.11-2012 9.24.4) instead.
	 */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *)"\x0a\x11", 2) < 0)
		ret = -1;

	/* Radio Measurement - Neighbor Report Response */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *)"\x05\x05", 2) < 0)
		ret = -1;

	/* Radio Measurement - Radio Measurement Request */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *)"\x05\x00", 2) < 0)
		ret = -1;

#ifdef CONFIG_P2P
	/* P2P Public Action */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *) "\x04\x09\x50\x6f\x9a\x09", 6) < 0)
		ret = -1;
	/* P2P Action */
	if (wpa_drv_register_action_frame(if_ctx, (u8 *) "\x7f\x50\x6f\x9a\x09", 5) < 0)
		ret = -1;
#endif /* CONFIG_P2P */

	return ret;
}

#ifdef CONFIG_WNM
/* If @frame is a WNM-Sleep Mode Response that accepts a request to enter
 * WNM-Sleep, return its WNM Sleep Interval through @intval and 0; otherwise -1.
 * Upstream wpa_supplicant does not pass the granted interval to wnm_oper(), so
 * the driver reads it from the frame on the way in.
 */
static int wnm_sleep_resp_intval(const u8 *frame, size_t len, u16 *intval)
{
	const u8 *pos, *end = frame + len, *elem = NULL;
	u16 key_len;

	/* header, category, action, dialog token, key data length */
	if (len < 24 + 5 || frame[24] != WLAN_ACTION_WNM ||
	    frame[25] != WNM_SLEEP_MODE_RESP) {
		return -1;
	}

	key_len = WPA_GET_LE16(frame + 27);
	pos = frame + 29;
	if (end - pos < key_len) {
		return -1;
	}
	pos += key_len;

	while (end - pos >= 2 && end - pos >= 2 + pos[1]) {
		/* WNM-Sleep Mode element: action type, response status,
		 * WNM Sleep Interval.
		 */
		if (pos[0] == WLAN_EID_WNMSLEEP && pos[1] >= 4) {
			/* wnm_sta.c acts on the last such element */
			elem = pos;
		}
		pos += 2 + pos[1];
	}

	if (!elem || elem[2] != WNM_SLEEP_MODE_ENTER ||
	    elem[3] != WNM_STATUS_SLEEP_ACCEPT) {
		return -1;
	}

	*intval = WPA_GET_LE16(elem + 4);
	return 0;
}
#endif /* CONFIG_WNM */

static void wpa_drv_zep_event_mgmt_rx(struct zep_drv_if_ctx *if_ctx,
		char *frame, int frame_len,
		int frequency, int rx_signal_dbm)
{
	const struct ieee80211_mgmt *mgmt;

	union wpa_event_data event;
	u16 fc, stype;
	int rx_freq = 0;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	wpa_printf(MSG_MSGDUMP, "wpa_supp: Frame event");
	mgmt = (const struct ieee80211_mgmt *)frame;

	if (frame_len < 24) {
		wpa_printf(MSG_DEBUG, "wpa_supp: Too short management frame");
		return;
	}

	fc = le_to_host16(mgmt->frame_control);
	stype = WLAN_FC_GET_STYPE(fc);

#ifdef CONFIG_WNM
	if (stype == WLAN_FC_STYPE_ACTION && if_ctx->wnm_sleep_enter_pending &&
	    if_ctx->associated && ether_addr_equal(mgmt->sa, if_ctx->bssid)) {
		u16 intval;

		if (!wnm_sleep_resp_intval((const u8 *)frame, frame_len,
					   &intval)) {
			if_ctx->wnm_sleep_intval = intval;
		}
	}
#endif /* CONFIG_WNM */

	if (stype == WLAN_FC_STYPE_PROBE_REQ && !if_ctx->probe_req_listen && !if_ctx->ap_probe_req_listen) {
		wpa_printf(MSG_MSGDUMP, "wpa_supp: Device not in probe req listen mode - ignore frame");
		return;
	}
	os_memset(&event, 0, sizeof(event));

	if (frequency) {
		event.rx_mgmt.freq = frequency;
		rx_freq = event.rx_mgmt.freq;
	}

	event.rx_mgmt.frame = frame;
	event.rx_mgmt.frame_len = frame_len;
	event.rx_mgmt.ssi_signal = rx_signal_dbm;

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_RX_MGMT, &event);
	else
#endif
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_RX_MGMT, &event);
}

static void wpa_drv_zep_event_ecsa_complete(struct zep_drv_if_ctx *if_ctx, union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_CH_SWITCH, event);
	else
#endif
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_CH_SWITCH, event);
}

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
static void wpa_drv_zep_event_dfs_cac_started(struct zep_drv_if_ctx *if_ctx, union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(MSG_WARNING, "%s: if_ctx is not inited", __func__);
		return;
	}
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_DFS_CAC_STARTED, event);
	else
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_DFS_CAC_STARTED, event);
}

static void wpa_drv_zep_event_dfs_cac_finished(struct zep_drv_if_ctx *if_ctx, union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(MSG_WARNING, "%s: if_ctx is not inited", __func__);
		return;
	}
	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_DFS_CAC_FINISHED, event);
	else
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_DFS_CAC_FINISHED, event);
}
#endif

static void wpa_drv_zep_event_signal_change(struct zep_drv_if_ctx *if_ctx,
					    union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_SIGNAL_CHANGE, event);
}

static void wpa_drv_zep_event_roc_complete(struct zep_drv_if_ctx *if_ctx,
					    int freq, unsigned int duration, u64 cookie)
{
	union wpa_event_data event;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	if (cookie != if_ctx->remain_on_channel_cookie) {
		wpa_printf(MSG_DEBUG, "wpa_supp: No matching cookie found for ROC complete event");
		return;
	}

	os_memset(&event, 0, sizeof(event));
	event.remain_on_channel.freq = freq;
	event.remain_on_channel.duration = duration;
	wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_REMAIN_ON_CHANNEL, &event);

}

static void wpa_drv_zep_event_roc_cancel_complete(struct zep_drv_if_ctx *if_ctx,
						   int freq, u64 cookie)
{
	union wpa_event_data event;

	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}

	if (cookie == if_ctx->remain_on_channel_cookie) {
		os_memset(&event, 0, sizeof(event));
		event.remain_on_channel.freq = freq;
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx,
			EVENT_CANCEL_REMAIN_ON_CHANNEL, &event);
	}
}

static void wpa_drv_zep_event_cookie_event(struct zep_drv_if_ctx *if_ctx,
					  u64 host_cookie, u64 cookie)
{
	if (!if_ctx) {
		wpa_printf(
		    MSG_WARNING, "%s: Missing interface context", __func__);
		return;
	}
	if (if_ctx->pending_remain_on_channel) {
		if_ctx->remain_on_channel_cookie = cookie;
		if_ctx->pending_remain_on_channel = false;
		k_sem_give(&if_ctx->drv_resp_sem);
	} else {
		wpa_printf(MSG_DEBUG, "wpa_supp: Unexpected cookie event received");
	}
}

static struct hostapd_hw_modes *
wpa_driver_wpa_supp_postprocess_modes(struct hostapd_hw_modes *modes,
		u16 *num_modes)
{
	u16 m;
	struct hostapd_hw_modes *mode11g = NULL, *nmodes, *mode;
	int i, mode11g_idx = -1;

	/* heuristic to set up modes */
	for (m = 0; m < *num_modes; m++) {
		if (!modes[m].num_channels)
			continue;
		if (modes[m].channels[0].freq < 4000) {
			modes[m].mode = HOSTAPD_MODE_IEEE80211B;
			for (i = 0; i < modes[m].num_rates; i++) {
				if (modes[m].rates[i] > 200) {
					modes[m].mode = HOSTAPD_MODE_IEEE80211G;
					break;
				}
			}
		} else if (modes[m].channels[0].freq > 50000)
			modes[m].mode = HOSTAPD_MODE_IEEE80211AD;
		else
			modes[m].mode = HOSTAPD_MODE_IEEE80211A;
	}

	/* If only 802.11g mode is included, use it to construct matching
	 * 802.11b mode data. */

	for (m = 0; m < *num_modes; m++) {
		if (modes[m].mode == HOSTAPD_MODE_IEEE80211B)
			return modes; /* 802.11b already included */
		if (modes[m].mode == HOSTAPD_MODE_IEEE80211G)
			mode11g_idx = m;
	}

	if (mode11g_idx < 0)
		return modes; /* 2.4 GHz band not supported at all */

	nmodes = os_realloc_array(modes, *num_modes + 1, sizeof(*nmodes));
	if (nmodes == NULL)
		return modes; /* Could not add 802.11b mode */

	mode = &nmodes[*num_modes];
	os_memset(mode, 0, sizeof(*mode));
	(*num_modes)++;
	modes = nmodes;

	mode->mode = HOSTAPD_MODE_IEEE80211B;
	mode11g = &modes[mode11g_idx];
	mode->num_channels = mode11g->num_channels;
	mode->channels = os_memdup(mode11g->channels,
			mode11g->num_channels *
			sizeof(struct hostapd_channel_data));
	if (mode->channels == NULL) {
		(*num_modes)--;
		return modes; /* Could not add 802.11b mode */
	}

	mode->num_rates = 0;
	mode->rates = os_malloc(4 * sizeof(int));
	if (mode->rates == NULL) {
		os_free(mode->channels);
		(*num_modes)--;
		return modes; /* Could not add 802.11b mode */
	}

	for (i = 0; i < mode11g->num_rates; i++) {
		if (mode11g->rates[i] != 10 && mode11g->rates[i] != 20 &&
				mode11g->rates[i] != 55 && mode11g->rates[i] != 110)
			continue;
		mode->rates[mode->num_rates] = mode11g->rates[i];
		mode->num_rates++;
		if (mode->num_rates == 4)
			break;
	}

	if (mode->num_rates == 0) {
		os_free(mode->channels);
		os_free(mode->rates);
		(*num_modes)--;
		return modes; /* No 802.11b rates */
	}

	wpa_printf(MSG_DEBUG, "wpa_supp: Added 802.11b mode based on 802.11g "
			"information");

	return modes;
}

struct hostapd_hw_modes *wpa_drv_zep_get_hw_feature_data(void *priv,
		u16 *num_modes,
		u16 *flags, u8 *dfs_domain,
		char *alpha2, size_t alpha2_len)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	struct hostapd_hw_modes *modes = NULL;
	int ret = -1;

	if_ctx = priv;

	if (alpha2 && alpha2_len)
		alpha2[0] = '\0';

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->get_wiphy) {
		wpa_printf(MSG_ERROR, "%s: get_wiphy op not supported", __func__);
		goto out;
	}

	struct phy_info_arg result = {
		.num_modes = num_modes,
		.modes = NULL,
		.last_mode = -1,
		.failed = 0,
		.dfs_domain = 0,
	};

	*num_modes = 0;
	*flags = 0;
	*dfs_domain = 0;

	k_mutex_lock(&if_ctx->phy_info_lock, K_FOREVER);
	if_ctx->phy_info_arg = &result;
	k_mutex_unlock(&if_ctx->phy_info_lock);

	k_sem_reset(&if_ctx->drv_resp_sem);

	ret = dev_ops->get_wiphy(if_ctx->dev_priv);
	if (ret == 0 &&
	    k_sem_take(&if_ctx->drv_resp_sem, K_SECONDS(GET_WIPHY_TIMEOUT)) != 0) {
		wpa_printf(MSG_ERROR, "%s: Timed out waiting for wiphy info", __func__);
	}

	/* result lives on this stack frame, so a late band event must not see it.
	 * drv_resp_sem is shared with other requests, so also drop a "done" that
	 * arrived after the timeout.
	 */
	k_mutex_lock(&if_ctx->phy_info_lock, K_FOREVER);
	if_ctx->phy_info_arg = NULL;
	k_sem_reset(&if_ctx->drv_resp_sem);
	k_mutex_unlock(&if_ctx->phy_info_lock);

	if (ret < 0) {
		return NULL;
	}

	if (!result.modes) {
		return NULL;
	}

	*dfs_domain = result.dfs_domain;

	modes = wpa_driver_wpa_supp_postprocess_modes(result.modes,
			num_modes);

out:
	return modes;
}

static void *wpa_drv_zep_global_init(void *ctx)
{
	struct zep_drv_ctx *drv_ctx = NULL;

	drv_ctx = os_zalloc(sizeof(*drv_ctx));
	if (!drv_ctx) {
		return NULL;
	}

	drv_ctx->supp_ctx = ctx;

	return drv_ctx;
}


static void wpa_drv_zep_global_deinit(void *priv)
{
	struct zep_drv_ctx *drv_ctx = priv;

	if (!drv_ctx) {
		return;
	}

	os_free(drv_ctx);
}


/**
 * wpa_driver_zep_init - Initialize Zephyr driver interface
 * @ctx: Context to be used when calling wpa_supplicant functions,
 *       e.g., wpa_supplicant_event_wrapper()
 * @ifname: Interface name, e.g., wlan0
 * @global_priv: private driver global data from global_init()
 *
 * Returns: Pointer to private data, %NULL on failure
 */
static void *wpa_drv_zep_init(void *ctx,
			      const char *ifname,
			      void *global_priv,
			      enum wpa_p2p_mode p2p_mode)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	struct zep_wpa_supp_dev_callbk_fns callbk_fns;
	const struct device *device;
	struct net_if *iface;

	iface = net_if_get_by_index(net_if_get_by_name(ifname));

	device = net_if_get_device(iface);
	if (!device) {
		wpa_printf(MSG_ERROR, "%s: Interface %s not found", __func__, ifname);
		goto out;
	}

	if_ctx = os_zalloc(sizeof(*if_ctx));
	if (if_ctx == NULL) {
		goto out;
	}

	if_ctx->supp_if_ctx = ctx;
	if_ctx->iface = iface;
	if_ctx->dev_ctx = device;
	if_ctx->drv_ctx = global_priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if ((!dev_ops) || (!dev_ops->init)) {
		wpa_printf(MSG_ERROR, "%s: init op not supported", __func__);
		os_free(if_ctx);
		if_ctx = NULL;
		goto out;
	}

	os_memset(&callbk_fns, 0, sizeof(callbk_fns));

	callbk_fns.scan_start = wpa_drv_zep_event_proc_scan_start;
	callbk_fns.scan_done = wpa_drv_zep_event_proc_scan_done;
	callbk_fns.scan_res = wpa_drv_zep_event_proc_scan_res;
	callbk_fns.sched_scan_stopped = wpa_drv_zep_event_proc_sched_scan_stopped;
	callbk_fns.auth_resp = wpa_drv_zep_event_proc_auth_resp;
	callbk_fns.assoc_resp = wpa_drv_zep_event_proc_assoc_resp;
	callbk_fns.deauth = wpa_drv_zep_event_proc_deauth;
	callbk_fns.disassoc = wpa_drv_zep_event_proc_disassoc;
	callbk_fns.mgmt_tx_status = wpa_drv_zep_event_mgmt_tx_status;
	callbk_fns.unprot_deauth = wpa_drv_zep_event_proc_unprot_deauth;
	callbk_fns.unprot_disassoc = wpa_drv_zep_event_proc_unprot_disassoc;
	callbk_fns.get_wiphy_res = wpa_drv_zep_event_get_wiphy;
	callbk_fns.mgmt_rx = wpa_drv_zep_event_mgmt_rx;
	callbk_fns.chan_list_changed = wpa_drv_zep_event_chan_list_changed;
	callbk_fns.mac_changed = wpa_drv_zep_event_mac_changed;
	callbk_fns.ecsa_complete = wpa_drv_zep_event_ecsa_complete;
	callbk_fns.signal_change = wpa_drv_zep_event_signal_change;
	callbk_fns.roc_complete = wpa_drv_zep_event_roc_complete;
	callbk_fns.roc_cancel_complete = wpa_drv_zep_event_roc_cancel_complete;
	callbk_fns.cookie_event = wpa_drv_zep_event_cookie_event;
#if CONFIG_WIFI_NM_WPA_SUPPLICANT_NAN
	callbk_fns.nan_cluster_join = wpa_drv_zep_event_proc_nan_cluster_join;
#endif /* CONFIG_WIFI_NM_WPA_SUPPLICANT_NAN */

	if_ctx->dev_priv = dev_ops->init(if_ctx,
					 ifname,
					 &callbk_fns);
	if (!if_ctx->dev_priv) {
		wpa_printf(MSG_ERROR,
			   "%s: Failed to initialize the interface",
			   __func__);
		os_free(if_ctx);
		if_ctx = NULL;
		goto out;
	}

	k_sem_init(&if_ctx->drv_resp_sem, 0, 1);
	k_mutex_init(&if_ctx->phy_info_lock);
	if_ctx->remain_on_channel_cookie = 0;
	if_ctx->pending_remain_on_channel = false;
	if_ctx->probe_req_set = false;
	if_ctx->ap_probe_req_listen = false;

	wpa_drv_mgmt_subscribe_non_ap(if_ctx);

out:
	return if_ctx;
}


static void wpa_drv_zep_deinit(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;

	if_ctx = priv;

	/* Scan done may never arrive if the device is torn down mid-scan, so
	 * drop the pending timeout before if_ctx is freed.
	 */
	eloop_cancel_timeout(wpa_drv_zep_scan_timeout, if_ctx, ELOOP_ALL_CTX);

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->deinit) {
		wpa_printf(MSG_ERROR, "%s: deinit op not supported", __func__);
		goto out;
	}

	dev_ops->deinit(if_ctx->dev_priv);

out:
	os_free(if_ctx);
}

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
static void wpa_drv_zep_event_acs_channel_selected(struct zep_drv_if_ctx *if_ctx, union wpa_event_data *event)
{
	if (!if_ctx) {
		wpa_printf(MSG_WARNING, "%s: if_ctx is not inited", __func__);
		return;
	}

	if (if_ctx->hapd)
		hostapd_event_wrapper(if_ctx->hapd, EVENT_ACS_CHANNEL_SELECTED, event);
	else
		wpa_supplicant_event_wrapper(if_ctx->supp_if_ctx, EVENT_ACS_CHANNEL_SELECTED, event);
}

static void *wpa_drv_zep_hapd_init(struct hostapd_data *hapd, struct wpa_init_params *params)
{
	struct zep_drv_if_ctx *if_ctx              = NULL;
	struct net_if *iface                       = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	const struct device *device                = NULL;
	const struct net_linkaddr *link_addr       = NULL;
	struct zep_hostapd_dev_callbk_fns callbk_fns;

	iface = net_if_get_by_index(net_if_get_by_name(params->ifname));
	if(iface != net_if_get_wifi_sap()) {
		wpa_printf(MSG_ERROR, "%s: Interface %s not found", __func__, params->ifname);
		goto out;
	}

	device = net_if_get_device(iface);
	if (!device) {
		wpa_printf(MSG_ERROR, "%s: Device not found for %s", __func__, params->ifname);
		goto out;
	}

	if_ctx = os_zalloc(sizeof(*if_ctx));
	if (if_ctx == NULL) {
		goto out;
	}

	if_ctx->hapd  = hapd;
	if_ctx->is_ap = 1;

	if_ctx->dev_ctx = device;
	if_ctx->drv_ctx = params->global_priv;
	link_addr = net_if_get_link_addr(net_if_get_wifi_sap());
	os_memcpy(params->own_addr, link_addr->addr, link_addr->len);

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->hapd_init) {
		wpa_printf(MSG_ERROR, "%s: hapd_init op not supported", __func__);
		os_free(if_ctx);
		if_ctx = NULL;
		goto out;
	}

	os_memset(&callbk_fns, 0, sizeof(callbk_fns));

	callbk_fns.get_wiphy_res     = wpa_drv_zep_event_get_wiphy;
	callbk_fns.acs_channel_sel   = wpa_drv_zep_event_acs_channel_selected;
	callbk_fns.mgmt_rx           = wpa_drv_zep_event_mgmt_rx;
	callbk_fns.mgmt_tx_status    = wpa_drv_zep_event_mgmt_tx_status;
	callbk_fns.mac_changed       = wpa_drv_zep_event_mac_changed;
	callbk_fns.chan_list_changed = wpa_drv_zep_event_chan_list_changed;
	callbk_fns.ecsa_complete     = wpa_drv_zep_event_ecsa_complete;
	callbk_fns.dfs_cac_started   = wpa_drv_zep_event_dfs_cac_started;
	callbk_fns.dfs_cac_finished  = wpa_drv_zep_event_dfs_cac_finished;

	if_ctx->dev_priv = dev_ops->hapd_init(if_ctx, params->ifname, &callbk_fns);
	if (!if_ctx->dev_priv) {
		wpa_printf(MSG_ERROR, "%s: Failed to initialize the interface", __func__);
		os_free(if_ctx);
		if_ctx = NULL;
		goto out;
	}

	k_sem_init(&if_ctx->drv_resp_sem, 0, 1);
	k_mutex_init(&if_ctx->phy_info_lock);
out:
	return if_ctx;
}

static void wpa_drv_zep_hapd_deinit(void *priv)
{
	struct zep_drv_if_ctx *if_ctx              = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		return;
	}

	if_ctx = priv;

	eloop_cancel_timeout(wpa_drv_zep_scan_timeout, if_ctx, ELOOP_ALL_CTX);

	if (!if_ctx->dev_ctx) {
		wpa_printf(MSG_ERROR, "%s: dev_ctx is NULL", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->hapd_deinit) {
		wpa_printf(MSG_ERROR, "%s: No op registered for hapd deinit", __func__);
		goto out;
	}

	dev_ops->hapd_deinit(if_ctx->dev_priv);

out:
	os_free(if_ctx);
}

int wpa_drv_zep_do_acs(void *priv, struct drv_acs_params *params)
{
	struct zep_drv_if_ctx *if_ctx              = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	int ret                                    = -1;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->do_acs) {
		wpa_printf(MSG_ERROR, "%s: do_acs op not supported", __func__);
		goto out;
	}

	ret = dev_ops->do_acs(if_ctx->dev_priv, params);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: do_acs op failed", __func__);
		goto out;
	}

	ret = 0;

out:
	return ret;
}
#endif

static int wpa_drv_zep_scan2(void *priv, struct wpa_driver_scan_params *params)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int timeout = 0;
	int ret = -1;

	if (!priv || !params) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	if (if_ctx->scan_res2_get_in_prog) {
		wpa_printf(MSG_ERROR, "%s: Scan is already in progress", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->scan2) {
		wpa_printf(MSG_ERROR, "%s: scan2 op not supported", __func__);
		goto out;
	}

	ret = dev_ops->scan2(if_ctx->dev_priv, params);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: scan2 op failed", __func__);
		goto out;
	}

	/* The driver delivers events to notify when scan is
	 * complete, so use longer timeout to avoid race conditions
	 * with scanning and following association request.
	 */
	timeout = SCAN_TIMEOUT;

	wpa_printf(MSG_DEBUG,
		   "%s: Scan requested - scan timeout %d seconds",
		   __func__,
		   timeout);

	eloop_cancel_timeout(wpa_drv_zep_scan_timeout,
			     if_ctx,
			     if_ctx->supp_if_ctx);

	eloop_register_timeout(timeout,
			       0,
			       wpa_drv_zep_scan_timeout,
			       if_ctx,
			       if_ctx->supp_if_ctx);

	ret = 0;

out:
	return ret;
}


/**
 * wpa_drv_zep_get_scan_results2 - Fetch the latest scan results
 * @priv: Pointer to private data from wpa_drv_zep_init()
 * Returns: Scan results on success, -1 on failure
 */
struct wpa_scan_results *wpa_drv_zep_get_scan_results2(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->get_scan_results2) {
		wpa_printf(MSG_ERROR, "%s: get_scan_results2 op not supported", __func__);
		goto out;
	}

	if_ctx->scan_res2 = os_zalloc(sizeof(*if_ctx->scan_res2));
	if (!if_ctx->scan_res2) {
		wpa_printf(MSG_ERROR, "%s: Failed to alloc memory for scan results", __func__);
		goto out;
	}

	if_ctx->scan_res2_get_in_prog = true;
	k_sem_reset(&if_ctx->drv_resp_sem);

	ret = dev_ops->get_scan_results2(if_ctx->dev_priv);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: get_scan_results2 op failed", __func__);
		if_ctx->scan_res2_get_in_prog = false;
		goto out;
	}

	k_sem_take(&if_ctx->drv_resp_sem, K_SECONDS(SCAN_TIMEOUT));

	if (if_ctx->scan_res2_get_in_prog) {
		wpa_printf(MSG_ERROR, "%s: Timed out waiting for scan results", __func__);
		/* If this is a temporary issue, then we can allow subsequent scans */
		if_ctx->scan_res2_get_in_prog = false;
		ret = -1;
		goto out;
	}

	ret = 0;
out:
	if (ret == -1) {
		if (if_ctx->scan_res2) {
			wpa_scan_results_free(if_ctx->scan_res2);
			if_ctx->scan_res2 = NULL;
		}
	}

	return if_ctx->scan_res2;
}

/**
 * wpa_drv_zep_sched_scan - Start scheduled scan
 * @priv: Pointer to private driver data
 * @params: Scan parameters
 * Returns: 0 on success, -1 on failure
 *
 * This function initiates a scheduled scan. The driver will periodically
 * perform scans according to the scan plans specified in params.
 */
static int wpa_drv_zep_sched_scan(void *priv,
				  struct wpa_driver_scan_params *params)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: dev_ops is NULL", __func__);
		goto out;
	}

	/* Check if scheduled scan is supported */
	if (!dev_ops->sched_scan) {
		wpa_printf(MSG_INFO, "%s: Scheduled scan not supported by driver",
			   __func__);
		ret = -1;
		goto out;
	}

	/* Validate scan plans */
	if (!params->sched_scan_plans || params->sched_scan_plans_num == 0) {
		wpa_printf(MSG_ERROR,
			   "%s: Invalid sched_scan_plans configuration",
			   __func__);
		ret = -1;
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: Starting scheduled scan with %u plan(s)",
		   __func__, params->sched_scan_plans_num);

	/* Log scan plan details for debugging */
	for (unsigned int i = 0; i < params->sched_scan_plans_num; i++) {
		wpa_printf(MSG_DEBUG,
			   "sched_scan plan[%u]: interval=%u iterations=%u",
			   i,
			   params->sched_scan_plans[i].interval,
			   params->sched_scan_plans[i].iterations);
	}

	/* Call the driver's scheduled scan implementation */
	ret = dev_ops->sched_scan(if_ctx->dev_priv, params);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: Driver sched_scan failed: %d",
			   __func__, ret);
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: Scheduled scan started successfully", __func__);

	ret = 0;
out:
	return ret;
}

/**
 * wpa_drv_zep_stop_sched_scan - Stop scheduled scan
 * @priv: Pointer to private driver data
 * Returns: 0 on success, -1 on failure
 *
 * This function stops an ongoing scheduled scan.
 */
static int wpa_drv_zep_stop_sched_scan(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: dev_ops is NULL", __func__);
		goto out;
	}

	/* Check if stop scheduled scan is supported */
	if (!dev_ops->stop_sched_scan) {
		wpa_printf(MSG_ERROR,
			   "%s: Stop scheduled scan not supported by driver",
			   __func__);
		ret = -1;
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: Stopping scheduled scan", __func__);

	/* Call the driver's stop scheduled scan implementation */
	ret = dev_ops->stop_sched_scan(if_ctx->dev_priv);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: Driver stop_sched_scan failed: %d",
			   __func__, ret);
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: Scheduled scan stopped successfully", __func__);

	ret = 0;
out:
	return ret;
}

static int wpa_drv_zep_deauthenticate(void *priv, const u8 *addr,
				      u16 reason_code)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!addr)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	if (if_ctx->ft_roaming) {
		if_ctx->ft_roaming = false;
	}

	if (if_ctx->roaming) {
		if_ctx->roaming = false;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->deauthenticate) {
		wpa_printf(MSG_ERROR, "%s: deauthenticate op not supported", __func__);
		goto out;
	}

	ret = dev_ops->deauthenticate(if_ctx->dev_priv, addr, reason_code);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: deauthenticate op failed", __func__);
		goto out;
	}

	ret = 0;
out:
	return ret;
}


static int wpa_drv_zep_authenticate(void *priv,
				    struct wpa_driver_auth_params *params)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	struct wpa_bss *curr_bss;
	int ret = -1;
	struct wpa_supplicant *wpa_s = NULL;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	wpa_s = if_ctx->supp_if_ctx;
	if_ctx->ft_roaming = false;
	if_ctx->roaming = false;

	if (params->auth_alg == WPA_AUTH_ALG_FT) {
		if_ctx->ft_roaming = true;
	}

	if (wpa_s->assoc_freq) {
		if_ctx->roaming = true;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->authenticate) {
		wpa_printf(MSG_ERROR, "%s: authenticate op not supported", __func__);
		goto out;
	}

	os_memcpy(if_ctx->ssid, params->ssid, params->ssid_len);

	if_ctx->ssid_len = params->ssid_len;

	curr_bss = wpa_bss_get(if_ctx->supp_if_ctx, params->bssid, params->ssid, params->ssid_len);
	if (!curr_bss) {
		wpa_printf(MSG_ERROR, "%s: Failed to get BSS", __func__);
		ret = -1;
		goto out;
	}

	if (params->bssid)
		os_memcpy(if_ctx->auth_attempt_bssid, params->bssid, ETH_ALEN);

	if (if_ctx->associated)
		os_memcpy(if_ctx->prev_bssid, if_ctx->bssid, ETH_ALEN);

	os_memset(if_ctx->auth_bssid, 0, ETH_ALEN);

	if_ctx->associated = false;
#ifdef CONFIG_WNM
	if_ctx->wnm_sleep_enter_pending = false;
#endif

	ret = dev_ops->authenticate(if_ctx->dev_priv, params, curr_bss);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: authenticate op failed", __func__);
		goto out;
	}

	ret = 0;
out:
	return ret;
}


static int wpa_drv_zep_associate(void *priv,
				 struct wpa_driver_associate_params *params)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}


	if (IS_ENABLED(CONFIG_AP) && params->mode == IEEE80211_MODE_AP) {
		if (!dev_ops->init_ap) {
			wpa_printf(MSG_ERROR, "%s: init_ap op not supported", __func__);
			goto out;
		}

		ret = dev_ops->init_ap(if_ctx->dev_priv,
				  params);
	} else if (params->mode == IEEE80211_MODE_INFRA) {
		if (!dev_ops->associate) {
			wpa_printf(MSG_ERROR, "%s: associate op not supported", __func__);
			goto out;
		}

		/* For non-SME drivers authenticate() is not called, so cache
		 * the SSID here to keep wpa_drv_zep_get_ssid() functional
		 * after association.
		 */
		if (params->ssid && params->ssid_len > 0) {
			os_memcpy(if_ctx->ssid, params->ssid, params->ssid_len);
			if_ctx->ssid_len = params->ssid_len;
		}

		ret = dev_ops->associate(if_ctx->dev_priv,
				   params);
	} else {
		wpa_printf(MSG_ERROR, "%s: Unsupported mode", __func__);
		goto out;
	}

	if (ret) {
		wpa_printf(MSG_ERROR, "%s: associate op failed", __func__);
		goto out;
	}

	ret = 0;
out:
	return ret;
}


static int _wpa_drv_zep_set_key(void *priv,
				const char *ifname,
				enum wpa_alg alg,
				const u8 *addr,
				int key_idx,
				int set_tx,
				const u8 *seq,
				size_t seq_len,
				const u8 *key,
				size_t key_len,
				enum key_flag key_flag)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	struct net_if *iface;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}
	if ((alg != WPA_ALG_NONE) && !key) {
		wpa_printf(MSG_ERROR,
			   "%s: Missing mandatory params",
			   __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->set_key) {
		wpa_printf(MSG_ERROR, "%s: set_key op not supported", __func__);
		goto out;
	}

	iface = net_if_lookup_by_dev(if_ctx->dev_ctx);
	if (!iface) {
		wpa_printf(MSG_ERROR, "%s: Failed to get iface", __func__);
		goto out;
	}

	if (!net_if_is_admin_up(iface)) {
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: priv:%p alg %d addr %p key_idx %d set_tx %d seq %p "
		   "seq_len %zu key %p key_len %zu key_flag %x",
		   __func__,
		   if_ctx->dev_priv,
		   alg, addr,
		   key_idx,
		   set_tx,
		   seq,
		   seq_len,
		   key,
		   key_len,
		   key_flag);

	ret = dev_ops->set_key(if_ctx->dev_priv,
			       ifname,
			       alg,
			       addr,
			       key_idx,
			       set_tx,
			       seq,
			       seq_len,
			       key,
			       key_len,
			       key_flag);
	if (ret &&
	    /* key set early (step 3 of 4) for RX-only installation */
	    !((key_flag & KEY_FLAG_NEXT) && ret == -ENOTSUP)) {
		wpa_printf(MSG_ERROR, "%s: set_key op failed", __func__);
		goto out;
	}
out:
	return ret;
}


static int wpa_drv_zep_set_key(void* priv,
			       struct wpa_driver_set_key_params *params)
{
	return _wpa_drv_zep_set_key(priv,
				    params->ifname,
				    params->alg,
				    params->addr,
				    params->key_idx,
				    params->set_tx,
				    params->seq,
				    params->seq_len,
				    params->key,
				    params->key_len,
				    params->key_flag);
}


static int wpa_drv_zep_get_capa(void *priv, struct wpa_driver_capa *capa)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!capa)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->get_capa) {
		wpa_printf(MSG_ERROR, "%s: get_capa op not supported", __func__);
		goto out;
	}

	ret = dev_ops->get_capa(if_ctx->dev_priv, capa);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: get_capa op failed", __func__);
		goto out;
	}

	ret = 0;

	if_ctx->capa = *capa;

out:
	return ret;
}


static int wpa_drv_zep_get_bssid(void *priv, u8 *bssid)
{
	struct zep_drv_if_ctx *if_ctx = NULL;

	if_ctx = priv;

	os_memcpy(bssid, if_ctx->bssid, ETH_ALEN);

	return 0;
}


static int wpa_drv_zep_get_ssid(void *priv,
				u8 *ssid)
{
	struct zep_drv_if_ctx *if_ctx = NULL;

	if_ctx = priv;

	wpa_printf(MSG_DEBUG,
		   "%s: SSID size: %zu",
		   __func__,
		   if_ctx->ssid_len);

	os_memcpy(ssid, if_ctx->ssid, if_ctx->ssid_len);

	return if_ctx->ssid_len;
}


static int wpa_drv_zep_set_supp_port(void *priv,
				     int authorized)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	struct net_if *iface = NULL;

	int ret = -1;

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->set_supp_port) {
		wpa_printf(MSG_ERROR, "%s: set_supp_port op not supported", __func__);
		goto out;
	}

	iface = net_if_lookup_by_dev(if_ctx->dev_ctx);

	ret = dev_ops->set_supp_port(if_ctx->dev_priv,
				     authorized,
				     if_ctx->bssid);

#ifdef CONFIG_WIFI_STA_AUTO_DHCPV4
	if (authorized) {
#ifdef CONFIG_WIFI_NM_WPA_SUPPLICANT_SKIP_DHCP_ON_ROAMING
		if (if_ctx->ft_roaming == true || if_ctx->roaming == true) {
			if_ctx->roaming = false;
			if_ctx->ft_roaming = false;
		} else {
			net_dhcpv4_restart(iface);
		}
#else
		net_dhcpv4_restart(iface);
#endif
	}

#endif
out:
	return ret;
}

static int wpa_drv_zep_tx_control_port(void *priv, const u8 *dest, u16 proto,
				       const u8 *buf, size_t len, int no_encrypt,
				       int link_id)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	/* Unused till Wi-Fi7 MLO is supported in Zephyr */
	(void)link_id;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->tx_control_port) {
		wpa_printf(MSG_ERROR, "%s: tx_control_port op not supported",
			   __func__);
		goto out;
	}

	ret = dev_ops->tx_control_port(if_ctx->dev_priv, dest, proto, buf, len,
				       no_encrypt);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: tx_control_port op failed: %d",
			   __func__, ret);
		goto out;
	}

out:
	return ret;
}

static int wpa_drv_zep_signal_poll(void *priv, struct wpa_signal_info *si)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if (!si) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->signal_poll) {
		wpa_printf(MSG_ERROR, "%s: signal_poll op not supported", __func__);
		goto out;
	}

	ret = dev_ops->signal_poll(if_ctx->dev_priv, si, if_ctx->bssid);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: Signal polling failed: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

static int wpa_drv_zep_signal_monitor(void *priv, int threshold, int hysteresis)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);

	if (!dev_ops || !dev_ops->signal_monitor) {
		wpa_printf(MSG_ERROR, "%s: signal_monitor op not supported", __func__);
		goto out;
	}

	ret = dev_ops->signal_monitor(if_ctx->dev_priv, threshold, hysteresis);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: signal_monitor op failed: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

static int wpa_drv_zep_send_action(void *priv, unsigned int freq,
		unsigned int wait_time,
		const u8 *dst, const u8 *src,
		const u8 *bssid,
		const u8 *data, size_t data_len,
		int no_cck, int link_id)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;
	u8 *buf;
	struct ieee80211_hdr *hdr;

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->send_mlme) {
		wpa_printf(MSG_ERROR, "%s: send_mlme op not supported", __func__);
		goto out;
	}

	wpa_printf(MSG_DEBUG, "wpa_supp: Send Action frame ("
			"freq=%u MHz wait=%d ms no_cck=%d)",
			freq, wait_time, no_cck);

	buf = os_zalloc(24 + data_len);
	if (buf == NULL)
		return ret;

	os_memcpy(buf + 24, data, data_len);

	hdr = (struct ieee80211_hdr *)buf;
	hdr->frame_control =
		IEEE80211_FC(WLAN_FC_TYPE_MGMT, WLAN_FC_STYPE_ACTION);
	os_memcpy(hdr->addr1, dst, ETH_ALEN);
	os_memcpy(hdr->addr2, src, ETH_ALEN);
	os_memcpy(hdr->addr3, bssid, ETH_ALEN);

	ret = dev_ops->send_mlme(if_ctx->dev_priv, buf, 24 + data_len,
			0, freq, no_cck, 1,
			wait_time, 0);
	if (ret) {
		wpa_printf(MSG_ERROR, "wpa_supp: Failed to send Action frame: %d", ret);
	}
#ifdef CONFIG_WNM
	/* WNM-Sleep Mode Request: category, action, dialog token, then the
	 * WNM-Sleep element (id, len, action type).
	 */
	if (data_len >= 6 && data[0] == WLAN_ACTION_WNM &&
	    data[1] == WNM_SLEEP_MODE_REQ && data[3] == WLAN_EID_WNMSLEEP) {
		if_ctx->wnm_sleep_enter_pending =
			!ret && data[5] == WNM_SLEEP_MODE_ENTER;
		if_ctx->wnm_sleep_intval = 0;
	}
#endif /* CONFIG_WNM */

	os_free(buf);
out:
	return ret;
}

static int wpa_drv_zep_get_ext_capab(void *priv, enum wpa_driver_if_type type,
			const u8 **ext_capa, const u8 **ext_capa_mask,
			unsigned int *ext_capa_len)
{
	struct wpa_driver_capa capa;

	wpa_drv_zep_get_capa(priv, &capa);

	/* By default, use the per-radio values */
	*ext_capa = capa.extended_capa;
	*ext_capa_mask = capa.extended_capa_mask;
	*ext_capa_len = capa.extended_capa_len;

	return 0;
}

static int wpa_drv_zep_get_conn_info(void *priv, struct wpa_conn_info *ci)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if (!ci) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->get_conn_info) {
		wpa_printf(MSG_ERROR, "%s: get_conn_info op not supported", __func__);
		goto out;
	}

	ret = dev_ops->get_conn_info(if_ctx->dev_priv, ci);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: Failed to get connection info: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

static int wpa_drv_zep_set_country(void *priv, const char *alpha2_arg)
{
	struct zep_drv_if_ctx *if_ctx              = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	char alpha2[3];
	int ret = -1;

	if_ctx = priv;

	alpha2[0] = alpha2_arg[0];
	alpha2[1] = alpha2_arg[1];
	alpha2[2] = '\0';

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->set_country) {
		wpa_printf(MSG_ERROR, "%s: set_country op not supported", __func__);
		goto out;
	}

	ret = dev_ops->set_country(if_ctx->dev_priv, alpha2);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: set_country op failed", __func__);
		return ret;
	}

out:
	return ret;
}

static int wpa_drv_zep_get_country(void *priv, char *alpha2)
{
	struct zep_drv_if_ctx *if_ctx              = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	int ret                                    = -1;

	if_ctx = priv;

	alpha2[0] = '\0';

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->get_country) {
		wpa_printf(MSG_ERROR, "%s: get_country op not supported", __func__);
		goto out;
	}

	ret = dev_ops->get_country(if_ctx->dev_priv, alpha2);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: get_country op failed", __func__);
		return ret;
	}

	alpha2[2] = '\0';

out:
	return ret;
}

static const u8 *wpa_drv_zep_get_mac_addr(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = priv;

	return net_if_get_link_addr(if_ctx->iface)->addr;
}

#ifdef CONFIG_NAN
static int wpa_drv_zep_nan_start(void *priv,
				 const struct nan_cluster_config *conf)
{
	struct zep_drv_if_ctx *if_ctx;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret;

	if (!priv || !conf) {
		wpa_printf(MSG_ERROR, "%s: Invalid parameters", __func__);
		return -1;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->nan_start) {
		wpa_printf(MSG_ERROR, "%s: nan_start operation not supported",
			   __func__);
		return -1;
	}

	ret = dev_ops->nan_start(if_ctx->dev_priv, conf);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: nan_start operation failed: %d",
			   __func__, ret);
	}

	return ret;
}

static int wpa_drv_zep_nan_change_config(
	void *priv, const struct nan_cluster_config *conf)
{
	struct zep_drv_if_ctx *if_ctx;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret;

	if (!priv || !conf) {
		wpa_printf(MSG_ERROR, "%s: Invalid parameters", __func__);
		return -1;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->nan_change_config) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_change_config operation not supported",
			   __func__);
		return -1;
	}

	ret = dev_ops->nan_change_config(if_ctx->dev_priv, conf);
	if (ret) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_change_config operation failed: %d",
			   __func__, ret);
	}

	return ret;
}

static void wpa_drv_zep_nan_stop(void *priv)
{
	struct zep_drv_if_ctx *if_ctx;
	const struct zep_wpa_supp_dev_ops *dev_ops;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		return;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->nan_stop) {
		wpa_printf(MSG_ERROR, "%s: nan_stop operation not supported",
			   __func__);
		return;
	}

	dev_ops->nan_stop(if_ctx->dev_priv);
}

static int wpa_drv_zep_nan_config_schedule(
	void *priv, u8 map_id, struct nan_schedule_config *conf)
{
	struct zep_drv_if_ctx *if_ctx;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		return -1;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->nan_config_schedule) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_config_schedule operation not supported",
			   __func__);
		return -1;
	}

	/* conf == NULL is valid and clears the current schedule. */
	ret = dev_ops->nan_config_schedule(if_ctx->dev_priv, map_id, conf);
	if (ret) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_config_schedule operation failed: %d",
			   __func__, ret);
	}

	return ret;
}

static int wpa_drv_zep_nan_config_peer_schedule(
	void *priv, const u8 *peer, u16 cdw, u8 sequence_id,
	u16 max_chan_switch_time, const struct wpabuf *ulw,
	struct nan_peer_schedule_config *sched)
{
	struct zep_drv_if_ctx *if_ctx;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret;

	if (!priv || !peer || !sched) {
		wpa_printf(MSG_ERROR, "%s: Invalid parameters", __func__);
		return -1;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->nan_config_peer_schedule) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_config_peer_schedule operation not supported",
			   __func__);
		return -1;
	}

	ret = dev_ops->nan_config_peer_schedule(if_ctx->dev_priv, peer, cdw,
						sequence_id,
						max_chan_switch_time, ulw,
						sched);
	if (ret) {
		wpa_printf(MSG_ERROR,
			   "%s: nan_config_peer_schedule operation failed: %d",
			   __func__, ret);
	}

	return ret;
}
#endif /* CONFIG_NAN */

#ifdef CONFIG_AP
#ifndef CONFIG_WIFI_NM_HOSTAPD_AP
static int register_mgmt_frames_ap(struct zep_drv_if_ctx *if_ctx)
{
	const struct zep_wpa_supp_dev_ops *dev_ops;
	static const int stypes[] = {
		WLAN_FC_STYPE_AUTH,
		WLAN_FC_STYPE_ASSOC_REQ,
		WLAN_FC_STYPE_REASSOC_REQ,
		WLAN_FC_STYPE_DISASSOC,
		WLAN_FC_STYPE_DEAUTH,
		WLAN_FC_STYPE_PROBE_REQ,
	};
	int i, ret = -1;

	if (!if_ctx) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->register_mgmt_frame) {
		wpa_printf(MSG_ERROR, "%s: register_mgmt_frame op not supported", __func__);
		goto out;
	}

	for (i = 0; i < ARRAY_SIZE(stypes); i++) {
		ret = dev_ops->register_mgmt_frame(if_ctx->dev_priv,
						   stypes[i] << 4,
						   0,
						   NULL);
		if (ret) {
			wpa_printf(MSG_ERROR, "%s: register_mgmt_frame op failed", __func__);
			goto out;
		}
		if (stypes[i] == WLAN_FC_STYPE_PROBE_REQ) {
			if_ctx->ap_probe_req_listen = true;
		}
	}
#ifdef CONFIG_P2P
        /* P2P Public Action */
        if (wpa_drv_register_action_frame(if_ctx, (u8 *) "\x04\x09\x50\x6f\x9a\x09", 6) < 0) {
                ret = -1;
        }
        /* P2P Action */
        if (wpa_drv_register_action_frame(if_ctx, (u8 *) "\x7f\x50\x6f\x9a\x09", 5) < 0) {
                ret = -1;
        }
#endif /* CONFIG_P2P */

out:
	return ret;
}
#endif

static int wpa_drv_zep_set_ap(void *priv,
			      struct wpa_driver_ap_params *params)
{
#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	struct zep_drv_if_ctx *if_ctx              = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	int ret                                    = -1;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	if_ctx->beacon_set = params->reenable ? 0 : if_ctx->beacon_set;

	wpa_printf(MSG_EXCESSIVE, "beacon set : %d", if_ctx->beacon_set);
	wpa_hexdump(MSG_EXCESSIVE, "Beacon head", params->head, params->head_len);
	wpa_hexdump(MSG_EXCESSIVE, "Beacon tail", params->tail, params->tail_len);
	wpa_printf(MSG_EXCESSIVE, "beacon_int=%d", params->beacon_int);
	wpa_printf(MSG_EXCESSIVE, "beacon_rate=%u", params->beacon_rate);
	wpa_printf(MSG_EXCESSIVE, "rate_type=%d", params->rate_type);
	wpa_printf(MSG_EXCESSIVE, "dtim_period=%d", params->dtim_period);
	wpa_printf(MSG_EXCESSIVE, "ssid=%s", wpa_ssid_txt(params->ssid, params->ssid_len));
	wpa_printf(MSG_EXCESSIVE, "ht_opmode=%d", params->ht_opmode);
	if (params->freq) {
		wpa_printf(MSG_EXCESSIVE, "params->freq->freq: %d", params->freq->freq);
		wpa_printf(MSG_EXCESSIVE, "params->freq->channel: %d", params->freq->channel);
		wpa_printf(MSG_EXCESSIVE, "params->freq->ht_enabled: %d", params->freq->ht_enabled);
		wpa_printf(MSG_EXCESSIVE, "params->freq->sec_channel_offset: %d", params->freq->sec_channel_offset);
		wpa_printf(MSG_EXCESSIVE, "params->freq->vht_enabled: %d", params->freq->vht_enabled);
		wpa_printf(MSG_EXCESSIVE, "params->freq->he_enabled: %d", params->freq->he_enabled);
		wpa_printf(MSG_EXCESSIVE, "params->freq->bandwidth: %d", params->freq->bandwidth);
	}

	if (params->proberesp && params->proberesp_len) {
		wpa_hexdump(MSG_EXCESSIVE, "proberesp (offload)", params->proberesp, params->proberesp_len);
	}
	switch (params->hide_ssid)
	{
		case NO_SSID_HIDING:
			wpa_printf(MSG_EXCESSIVE, "hidden SSID not in use");
			break;
		case HIDDEN_SSID_ZERO_LEN:
			wpa_printf(MSG_EXCESSIVE, "hidden SSID zero len");
			break;
		case HIDDEN_SSID_ZERO_CONTENTS:
			wpa_printf(MSG_EXCESSIVE, "hidden SSID zero contents");
			break;
	}
	wpa_printf(MSG_EXCESSIVE, "privacy=%d", params->privacy);
	wpa_printf(MSG_EXCESSIVE, "auth_algs=0x%x", params->auth_algs);
	wpa_printf(MSG_EXCESSIVE, "wpa_version=0x%x", params->wpa_version);
	wpa_printf(MSG_EXCESSIVE, "key_mgmt_suites=0x%x", params->key_mgmt_suites);
	wpa_printf(MSG_EXCESSIVE, "pairwise_ciphers=0x%x", params->pairwise_ciphers);
	wpa_printf(MSG_EXCESSIVE, "group_cipher=0x%x", params->group_cipher);

	if (params->beacon_ies)
		wpa_hexdump_buf(MSG_EXCESSIVE, "beacon_ies", params->beacon_ies);
	if (params->proberesp_ies)
		wpa_hexdump_buf(MSG_EXCESSIVE, "proberesp_ies", params->proberesp_ies);
	if (params->assocresp_ies)
		wpa_hexdump_buf(MSG_EXCESSIVE, "assocresp_ies", params->assocresp_ies);

#ifdef CONFIG_IEEE80211AX
	if (params->he_spr_ctrl)
		wpa_printf(MSG_EXCESSIVE, "he_spr_ctrl=0x%x", params->he_spr_ctrl);
#endif

	if (params->twt_responder)
		wpa_printf(MSG_EXCESSIVE, "twt_responder=%d", params->twt_responder);

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->set_ap) {
		wpa_printf(MSG_ERROR, "%s: set_ap op not supported", __func__);
		goto out;
	}

	ret = dev_ops->set_ap(if_ctx->dev_priv, if_ctx->beacon_set, params);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: set_ap op failed", __func__);
		goto out;
	}

	if_ctx->beacon_set = 1;
	if_ctx->ap_probe_req_listen = true;

	ret = 0;

#else
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}

	if (!if_ctx->beacon_set && !dev_ops->start_ap) {
		wpa_printf(MSG_ERROR, "%s: start_ap op not supported", __func__);
		goto out;
	} else if (if_ctx->beacon_set && !dev_ops->change_beacon) {
		wpa_printf(MSG_ERROR, "%s: change_beacon op not supported", __func__);
		goto out;
	}

	if (!if_ctx->beacon_set) {
		ret = register_mgmt_frames_ap(if_ctx);
		if (ret) {
			wpa_printf(MSG_ERROR, "%s: register_mgmt_frames_ap failed", __func__);
			goto out;
		}
		ret = dev_ops->start_ap(if_ctx->dev_priv,
					params);
		if (ret) {
			wpa_printf(MSG_ERROR, "%s: start_ap op failed: %d", __func__, ret);
			goto out;
		}
	} else {
		ret = dev_ops->change_beacon(if_ctx->dev_priv,
					     params);
		if (ret) {
			wpa_printf(MSG_ERROR, "%s: change_beacon op failed: %d", __func__, ret);
			goto out;
		}
	}

	if (!if_ctx->beacon_set) {
		if_ctx->beacon_set = true;
	}

	if_ctx->freq = params->freq->freq;
#endif
out:
	return ret;
}

int wpa_drv_zep_stop_ap(void *priv, int link_id)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	/* Unused till Wi-Fi7 MLO is supported in Zephyr */
	(void)link_id;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->stop_ap) {
		wpa_printf(MSG_ERROR, "%s: stop_ap op not supported", __func__);
		goto out;
	}

	ret = dev_ops->stop_ap(if_ctx->dev_priv);

	if (ret) {
		wpa_printf(MSG_ERROR, "%s: stop_ap op failed: %d", __func__, ret);
		goto out;
	}

	if_ctx->freq = 0;
out:
	if (if_ctx) {
		if_ctx->beacon_set = false;
		if_ctx->ap_probe_req_listen = false;
		if_ctx->probe_req_set = false;
	}
	return ret;
}

int wpa_drv_zep_deinit_ap(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->deinit_ap
	) {
		wpa_printf(MSG_ERROR, "%s: deinit_ap op not supported", __func__);
		goto out;
	}

	ret = dev_ops->deinit_ap(if_ctx->dev_priv);

	if (ret) {
		wpa_printf(MSG_ERROR, "%s: deinit_ap op failed: %d", __func__, ret);
		goto out;
	}
	if_ctx->ap_probe_req_listen = false;
out:
	if (if_ctx) {
		if_ctx->beacon_set = false;
		if_ctx->probe_req_set = false;
	}
	return ret;
}

int wpa_drv_zep_sta_add(void *priv, struct hostapd_sta_add_params *params)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!params)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->sta_add) {
		wpa_printf(MSG_ERROR, "%s: sta_add op not supported", __func__);
		goto out;
	}

	ret = dev_ops->sta_add(if_ctx->dev_priv, params);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: sta_add op failed: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

int wpa_drv_zep_sta_set_flags(void *priv, const u8 *addr, u32 total_flags,
	u32 flags_or, u32 flags_and)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!addr)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->sta_set_flags) {
		wpa_printf(MSG_ERROR, "%s: sta_set_flags op not supported",
			   __func__);
		goto out;
	}

	ret = dev_ops->sta_set_flags(if_ctx->dev_priv, addr, total_flags, flags_or, flags_and);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: sta_set_flags op failed: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

int wpa_drv_zep_sta_deauth(void *priv, const u8 *own_addr, const u8 *addr, u16 reason_code,
		int link_id)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;
	struct ieee80211_mgmt mgmt;

	/* Unused till Wi-Fi7 MLO is supported in Zephyr */
	(void)link_id;

	if ((!priv) || (!addr)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: addr %p reason_code %d",
		   __func__, addr, reason_code);

	memset(&mgmt, 0, sizeof(mgmt));
	mgmt.frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_DEAUTH);
	memcpy(mgmt.da, addr, ETH_ALEN);
	memcpy(mgmt.sa, own_addr, ETH_ALEN);
	memcpy(mgmt.bssid, own_addr, ETH_ALEN);
	mgmt.u.deauth.reason_code = host_to_le16(reason_code);

	return wpa_drv_zep_send_mlme(priv, (u8 *) &mgmt,
					    IEEE80211_HDRLEN +
					    sizeof(mgmt.u.deauth), 0, if_ctx->freq, 0, 0,
					    0, 0, -1);
out:
	return ret;
}

int wpa_drv_zep_sta_disassoc(void *priv, const u8 *own_addr, const u8 *addr,
			     u16 reason_code, int link_id)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;
	struct ieee80211_mgmt mgmt;

	if ((!priv) || (!addr)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}

	wpa_printf(MSG_DEBUG, "%s: addr %p reason_code %d",
		   __func__, addr, reason_code);

	memset(&mgmt, 0, sizeof(mgmt));
	mgmt.frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_DISASSOC);
	memcpy(mgmt.da, addr, ETH_ALEN);
	memcpy(mgmt.sa, own_addr, ETH_ALEN);
	memcpy(mgmt.bssid, own_addr, ETH_ALEN);
	mgmt.u.disassoc.reason_code = host_to_le16(reason_code);

	return wpa_drv_zep_send_mlme(priv, (u8 *) &mgmt,
					    IEEE80211_HDRLEN +
					    sizeof(mgmt.u.disassoc), 0, if_ctx->freq, 0, 0,
					    0, 0, -1);
out:
	return ret;
}

int wpa_drv_zep_sta_remove(void *priv, const u8 *addr)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv) || (!addr)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->sta_remove) {
		wpa_printf(MSG_ERROR, "%s: sta_remove op not supported", __func__);
		goto out;
	}

	ret = dev_ops->sta_remove(if_ctx->dev_priv, addr);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: sta_remove op failed: %d", __func__, ret);
		goto out;
	}

out:
	return ret;
}

int wpa_drv_zep_send_mlme(void *priv, const u8 *data, size_t data_len, int noack,
	unsigned int freq, const u16 *csa_offs, size_t csa_offs_len, int no_encrypt,
	unsigned int wait, int link_id)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	/* Unused till Wi-Fi7 MLO is supported in Zephyr */
	(void)link_id;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}

	if (!dev_ops->send_mlme) {
		wpa_printf(MSG_ERROR, "%s: send_mlme op not supported",
			   __func__);
		goto out;
	}

	if (freq == 0) {
		freq = if_ctx->freq;
	}

	ret = dev_ops->send_mlme(if_ctx->dev_priv, data, data_len, noack, freq, 0, 0, wait, 0);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: send_mlme op failed: %d", __func__, ret);
		goto out;
	}
	ret = 0;
out:
	return ret;
}

int wpa_drv_hapd_send_eapol(void *priv, const u8 *addr, const u8 *data, size_t data_len,
                            int encrypt, const u8 *own_addr, u32 flags, int link_id)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	int ret                       = -1;

	/* TODO: Unused for now, but might need for rekeying */
	(void)own_addr;
	(void)flags;
	(void)encrypt;
	/* Unused till Wi-Fi7 MLO is supported in Zephyr */
	(void)link_id;

#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	if (if_ctx->hapd != NULL) {
		struct hostapd_data *hapd = if_ctx->hapd;
		wpa_printf(MSG_DEBUG, "hostapd: Send EAPOL frame (encrypt=%d)", encrypt);
		ret = l2_packet_send(hapd->l2, addr, ETH_P_EAPOL, data, data_len);
		if (ret < 0) {
			wpa_printf(MSG_ERROR, "%s: l2_packet_send failed: %d", __func__, ret);
			goto out;
		}
	} else
#endif
	{
		/* wpa_supplicant path: STA or P2P GO */
		struct wpa_supplicant *wpa_s = if_ctx->supp_if_ctx;
		if (wpa_s == NULL) {
			wpa_printf(MSG_ERROR, "%s: wpa_s is NULL", __func__);
			goto out;
		}
		wpa_printf(MSG_DEBUG, "wpa_supp: Send EAPOL frame (encrypt=%d)", encrypt);
		ret = l2_packet_send(wpa_s->l2, addr, ETH_P_EAPOL, data, data_len);
		if (ret < 0) {
			wpa_printf(MSG_ERROR, "%s: l2_packet_send failed: %d", __func__, ret);
			goto out;
		}
	}

	ret = 0;
out:
	return ret;
}

int wpa_drv_zep_get_inact_sec(void *priv, const u8 *addr)
{
	struct zep_drv_if_ctx *if_ctx = priv;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops) {
		wpa_printf(MSG_ERROR, "%s: get_dev_ops failed", __func__);
		goto out;
	}

	if (!dev_ops->get_inact_sec) {
		wpa_printf(MSG_ERROR, "%s: get_inact_sec op not supported\n",
			   __func__);
		goto out;
	}

	ret = dev_ops->get_inact_sec(if_ctx->dev_priv, addr);
	if (ret < 0) {
		wpa_printf(MSG_ERROR, "%s: get_inact_sec op failed: %d\n", __func__, ret);
		goto out;
	}

out:
	return ret;
}
#endif /* CONFIG_AP */

int wpa_drv_zep_dpp_listen(void *priv, bool enable)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops;
	int ret = -1;

	if ((!priv)) {
		wpa_printf(MSG_ERROR, "%s: Invalid params", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->dpp_listen) {
		wpa_printf(MSG_ERROR, "%s: dpp_listen op not supported", __func__);
		goto out;
	}

	ret = dev_ops->dpp_listen(if_ctx->dev_priv, enable);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: dpp_listen op failed", __func__);
		goto out;
	}

out:
	return ret;

}

int wpa_drv_zep_remain_on_channel(void *priv, unsigned int freq,
				  unsigned int duration,
				  const u8 *filter_addr)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	u64 host_cookie = 0;
	int ret	= -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->remain_on_channel) {
		wpa_printf(MSG_ERROR, "%s: remain_on_channel op not supported", __func__);
		goto out;
	}

	host_cookie = if_ctx->remain_on_channel_cookie++;
	if_ctx->pending_remain_on_channel = true;
	ret = dev_ops->remain_on_channel(if_ctx->dev_priv, freq, duration, host_cookie);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: remain_on_channel op failed: %d", __func__, ret);
		if_ctx->pending_remain_on_channel = false;
		goto out;
	}

	ret = k_sem_take(&if_ctx->drv_resp_sem, K_MSEC(COOKIE_RESP_EVENT_TIMEOUT));
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: remain_on_channel wait failed", __func__);
		goto out;
	}

out:
	return ret;
}

int wpa_drv_zep_cancel_remain_on_channel(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	int ret	= -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->cancel_remain_on_channel) {
		wpa_printf(MSG_ERROR, "%s: cancel_remain_on_channel op not supported", __func__);
		goto out;
	}

	ret = dev_ops->cancel_remain_on_channel(if_ctx->dev_priv, if_ctx->remain_on_channel_cookie);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: cancel_roc op failed", __func__);
		goto out;
	}

out:
	return ret;
}

int wpa_drv_zep_probe_req_report(void *priv, int report)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	int ret = -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;

	if (!report) {
		wpa_printf(MSG_DEBUG, "%s: Unregister probe request report", __func__);
		if_ctx->probe_req_listen = false;
		return 0;
	}

	if_ctx->probe_req_listen = true;
	if(if_ctx->probe_req_set) {
		wpa_printf(MSG_DEBUG, "%s: Probe request already registered", __func__);
		return 0;
	}

	ret = wpa_drv_register_frame(priv, WLAN_FC_STYPE_PROBE_REQ << 4,
							NULL, 0, 0);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: register probe req report failed", __func__);
		goto out;
	}

	if_ctx->probe_req_set = true;
out:
	return ret;
}

#ifdef CONFIG_WNM
/* WNM-Sleep Mode outcome reporting.
 *
 * The supplicant calls wnm_oper once the AP's WNM-Sleep Mode Response has been
 * processed. The driver only reports the outcome, as NET_EVENT_WIFI_WNM_SLEEP
 * on the interface: whoever requested WNM-Sleep configures power save and
 * extended sleep, both on entry and on exit.
 */
static void wnm_sleep_notify(struct zep_drv_if_ctx *if_ctx,
			     enum wifi_wnm_sleep_result result, u16 intval)
{
	struct wifi_wnm_sleep_info info = {
		.result = result,
		.interval = intval,
	};

	wifi_mgmt_raise_wnm_sleep_event(if_ctx->iface, &info);
}

static int wpa_drv_zep_wnm_oper(void *priv, enum wnm_oper oper, const u8 *peer,
				u8 *buf, u16 *buf_len)
{
	struct zep_drv_if_ctx *if_ctx = priv;

	if (!if_ctx || !if_ctx->iface) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		return -1;
	}

	switch (oper) {
	case WNM_SLEEP_ENTER_CONFIRM:
		/* if_ctx->wnm_sleep_intval is the WNM Sleep Interval granted by
		 * the AP, in DTIM intervals, captured from the WNM-Sleep Mode
		 * Response in wpa_drv_zep_event_mgmt_rx(). Consume it so a
		 * later confirm cannot report a stale value.
		 */
		wpa_printf(MSG_DEBUG,
			   "%s: WNM-Sleep accepted by " MACSTR " - interval %u DTIMs",
			   __func__, MAC2STR(peer), if_ctx->wnm_sleep_intval);
		wnm_sleep_notify(if_ctx, WIFI_WNM_SLEEP_ENTER_CONFIRM,
				 if_ctx->wnm_sleep_intval);
		if_ctx->wnm_sleep_intval = 0;
		if_ctx->wnm_sleep_enter_pending = false;
		return 0;

	case WNM_SLEEP_ENTER_FAIL:
	case WNM_SLEEP_EXIT_FAIL:
		wpa_printf(MSG_DEBUG, "%s: WNM-Sleep %s rejected by " MACSTR,
			   __func__,
			   oper == WNM_SLEEP_ENTER_FAIL ? "enter" : "exit",
			   MAC2STR(peer));
		wnm_sleep_notify(if_ctx, oper == WNM_SLEEP_ENTER_FAIL ?
				 WIFI_WNM_SLEEP_ENTER_FAIL :
				 WIFI_WNM_SLEEP_EXIT_FAIL, 0);
		if_ctx->wnm_sleep_intval = 0;
		if_ctx->wnm_sleep_enter_pending = false;
		return 0;

	case WNM_SLEEP_EXIT_CONFIRM:
		/* Extended sleep and power save are undone by whoever requested
		 * the exit, before it sends the Request.
		 */
		wpa_printf(MSG_DEBUG, "%s: WNM-Sleep exit confirmed by " MACSTR,
			   __func__, MAC2STR(peer));
		wnm_sleep_notify(if_ctx, WIFI_WNM_SLEEP_EXIT_CONFIRM, 0);
		return 0;

	default:
		/* TFS is not negotiated here. */
		wpa_printf(MSG_DEBUG, "%s: WNM oper %d not handled", __func__,
			   oper);
		return -1;
	}
}
#endif /* CONFIG_WNM */

void wpa_drv_zep_send_action_cancel_wait(void *priv)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->send_action_cancel_wait) {
		wpa_printf(MSG_DEBUG, "%s: send_action_cancel_wait op not supported", __func__);
		goto out;
	}

	dev_ops->send_action_cancel_wait(if_ctx->dev_priv);

out:
	return;
}

static int wpa_drv_zep_set_p2p_powersave(void *priv, int legacy_ps, int opp_ps,
				     int ctwindow)
{
	struct zep_drv_if_ctx *if_ctx = NULL;
	const struct zep_wpa_supp_dev_ops *dev_ops = NULL;
	int ret	= -1;

	if (!priv) {
		wpa_printf(MSG_ERROR, "%s: Invalid handle", __func__);
		goto out;
	}

	if_ctx = priv;
	dev_ops = get_dev_ops(if_ctx->dev_ctx);
	if (!dev_ops || !dev_ops->set_p2p_powersave) {
		wpa_printf(MSG_ERROR, "%s: set_p2p_powersave op not supported", __func__);
		goto out;
	}

	ret = dev_ops->set_p2p_powersave(if_ctx->dev_priv, legacy_ps, opp_ps, ctwindow);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: set_p2p_powersave op failed", __func__);
		goto out;
	}

out:
	return ret;
}

const struct wpa_driver_ops wpa_driver_zep_ops = {
	.name = "zephyr",
	.desc = "Zephyr wpa_supplicant driver",
	.global_init = wpa_drv_zep_global_init,
	.global_deinit = wpa_drv_zep_global_deinit,
	.init2 = wpa_drv_zep_init,
	.deinit = wpa_drv_zep_deinit,
	.scan2 = wpa_drv_zep_scan2,
	.abort_scan = wpa_drv_zep_abort_scan,
	.get_scan_results2 = wpa_drv_zep_get_scan_results2,
	.sched_scan = wpa_drv_zep_sched_scan,
	.stop_sched_scan = wpa_drv_zep_stop_sched_scan,
	.authenticate = wpa_drv_zep_authenticate,
	.associate = wpa_drv_zep_associate,
	.get_capa = wpa_drv_zep_get_capa,
	.get_bssid = wpa_drv_zep_get_bssid,
	.get_ssid = wpa_drv_zep_get_ssid,
	.set_supp_port = wpa_drv_zep_set_supp_port,
	.tx_control_port = wpa_drv_zep_tx_control_port,
	.deauthenticate = wpa_drv_zep_deauthenticate,
	.set_key = wpa_drv_zep_set_key,
	.signal_poll = wpa_drv_zep_signal_poll,
	.signal_monitor = wpa_drv_zep_signal_monitor,
	.send_action = wpa_drv_zep_send_action,
	.get_hw_feature_data = wpa_drv_zep_get_hw_feature_data,
	.get_ext_capab = wpa_drv_zep_get_ext_capab,
	.get_conn_info = wpa_drv_zep_get_conn_info,
	.set_country = wpa_drv_zep_set_country,
	.get_country = wpa_drv_zep_get_country,
	.get_mac_addr = wpa_drv_zep_get_mac_addr,
#ifdef CONFIG_NAN
	.nan_start = wpa_drv_zep_nan_start,
	.nan_change_config = wpa_drv_zep_nan_change_config,
	.nan_stop = wpa_drv_zep_nan_stop,
	.nan_config_schedule = wpa_drv_zep_nan_config_schedule,
	.nan_config_peer_schedule = wpa_drv_zep_nan_config_peer_schedule,
#endif /* CONFIG_NAN */
#ifdef CONFIG_AP
#ifdef CONFIG_WIFI_NM_HOSTAPD_AP
	.hapd_init = wpa_drv_zep_hapd_init,
	.hapd_deinit = wpa_drv_zep_hapd_deinit,
	.do_acs = wpa_drv_zep_do_acs,
#endif
	.hapd_send_eapol = wpa_drv_hapd_send_eapol,
	.send_mlme = wpa_drv_zep_send_mlme,
	.set_ap = wpa_drv_zep_set_ap,
	.stop_ap = wpa_drv_zep_stop_ap,
	.deinit_ap = wpa_drv_zep_deinit_ap,
	.sta_add = wpa_drv_zep_sta_add,
#ifndef CONFIG_WIFI_NM_HOSTAPD_AP
	.sta_set_flags = wpa_drv_zep_sta_set_flags,
#endif
	.sta_deauth = wpa_drv_zep_sta_deauth,
	.sta_disassoc = wpa_drv_zep_sta_disassoc,
	.sta_remove = wpa_drv_zep_sta_remove,
	.get_inact_sec = wpa_drv_zep_get_inact_sec,
#endif /* CONFIG_AP */
	.dpp_listen = wpa_drv_zep_dpp_listen,
	.remain_on_channel = wpa_drv_zep_remain_on_channel,
	.cancel_remain_on_channel = wpa_drv_zep_cancel_remain_on_channel,
	.probe_req_report = wpa_drv_zep_probe_req_report,
	.send_action_cancel_wait = wpa_drv_zep_send_action_cancel_wait,
	.set_p2p_powersave = wpa_drv_zep_set_p2p_powersave,
#ifdef CONFIG_WNM
	.wnm_oper = wpa_drv_zep_wnm_oper,
#endif
};
