// SPDX-License-Identifier: GPL-2.0-only
/*
 * SCSI Enclosure Services
 *
 * Copyright (C) 2008 James Bottomley <James.Bottomley@HansenPartnership.com>
 */

#include <linux/slab.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/enclosure.h>
#include <linux/unaligned.h>
#include <linux/pci.h>
#include <linux/device/bus.h>

#include <scsi/scsi.h>
#include <scsi/scsi_cmnd.h>
#include <scsi/scsi_dbg.h>
#include <scsi/scsi_device.h>
#include <scsi/scsi_driver.h>
#include <scsi/scsi_host.h>

#include <scsi/scsi_transport_sas.h>

#include <linux/libata.h>
#include "../ata/ahci.h"

/* PCIe protocol identifier for SES Additional Element Status */
#define SCSI_PROTOCOL_PCIE	0xb

struct ses_device {
	unsigned char *page1;
	unsigned char *page1_types;
	unsigned char *page2;
	unsigned char *page10;
	short page1_len;
	short page1_num_types;
	short page2_len;
	int page10_len;
	int page10_valid;	/* length of the data in page10, or 0 */
	struct mutex lock;	/* serializes refreshes and slot matching */
};

struct ses_component {
	u64 addr;
	int protocol;
};

static bool ses_page2_supported(struct enclosure_device *edev)
{
	struct ses_device *ses_dev = edev->scratch;

	return (ses_dev->page2 != NULL);
}

static int ses_probe(struct device *dev)
{
	struct scsi_device *sdev = to_scsi_device(dev);
	int err = -ENODEV;

	if (sdev->type != TYPE_ENCLOSURE)
		goto out;

	err = 0;
	sdev_printk(KERN_NOTICE, sdev, "Attached Enclosure device\n");

 out:
	return err;
}

#define SES_TIMEOUT		(30 * HZ)
#define SES_RETRIES		3
#define SES_POLL_PERIOD_S	60

static void init_device_slot_control(unsigned char *dest_desc,
				     struct enclosure_component *ecomp,
				     unsigned char *status)
{
	memcpy(dest_desc, status, 4);
	dest_desc[0] = 0;
	/* only clear byte 1 for ENCLOSURE_COMPONENT_DEVICE */
	if (ecomp->type == ENCLOSURE_COMPONENT_DEVICE)
		dest_desc[1] = 0;
	dest_desc[2] &= 0xde;
	dest_desc[3] &= 0x3c;
}


static int __ses_recv_diag(struct scsi_device *sdev, int page_code,
			   void *buf, int bufflen, int *resid)
{
	int ret;
	unsigned char cmd[] = {
		RECEIVE_DIAGNOSTIC,
		1,		/* Set PCV bit */
		page_code,
		bufflen >> 8,
		bufflen & 0xff,
		0
	};
	unsigned char recv_page_code;
	struct scsi_failure failure_defs[] = {
		{
			.sense_key = UNIT_ATTENTION,
			.asc = 0x29,
			.ascq = SCMD_FAILURE_ASCQ_ANY,
			.allowed = SES_RETRIES,
			.result = SAM_STAT_CHECK_CONDITION,
		},
		{
			.sense_key = NOT_READY,
			.asc = SCMD_FAILURE_ASC_ANY,
			.ascq = SCMD_FAILURE_ASCQ_ANY,
			.allowed = SES_RETRIES,
			.result = SAM_STAT_CHECK_CONDITION,
		},
		{}
	};
	struct scsi_failures failures = {
		.failure_definitions = failure_defs,
	};
	const struct scsi_exec_args exec_args = {
		.failures = &failures,
		.resid = resid,
	};

	ret = scsi_execute_cmd(sdev, cmd, REQ_OP_DRV_IN, buf, bufflen,
			       SES_TIMEOUT, 1, &exec_args);
	if (unlikely(ret))
		return ret;

	recv_page_code = ((unsigned char *)buf)[0];

	if (likely(recv_page_code == page_code))
		return ret;

	/* successful diagnostic but wrong page code.  This happens to some
	 * USB devices, just print a message and pretend there was an error */

	sdev_printk(KERN_ERR, sdev,
		    "Wrong diagnostic page; asked for %d got %u\n",
		    page_code, recv_page_code);

	return -EINVAL;
}

static int ses_recv_diag(struct scsi_device *sdev, int page_code,
			 void *buf, int bufflen)
{
	return __ses_recv_diag(sdev, page_code, buf, bufflen, NULL);
}

static int ses_send_diag(struct scsi_device *sdev, int page_code,
			 void *buf, int bufflen)
{
	int result;

	unsigned char cmd[] = {
		SEND_DIAGNOSTIC,
		0x10,		/* Set PF bit */
		0,
		bufflen >> 8,
		bufflen & 0xff,
		0
	};
	struct scsi_failure failure_defs[] = {
		{
			.sense_key = UNIT_ATTENTION,
			.asc = 0x29,
			.ascq = SCMD_FAILURE_ASCQ_ANY,
			.allowed = SES_RETRIES,
			.result = SAM_STAT_CHECK_CONDITION,
		},
		{
			.sense_key = NOT_READY,
			.asc = SCMD_FAILURE_ASC_ANY,
			.ascq = SCMD_FAILURE_ASCQ_ANY,
			.allowed = SES_RETRIES,
			.result = SAM_STAT_CHECK_CONDITION,
		},
		{}
	};
	struct scsi_failures failures = {
		.failure_definitions = failure_defs,
	};
	const struct scsi_exec_args exec_args = {
		.failures = &failures,
	};

	result = scsi_execute_cmd(sdev, cmd, REQ_OP_DRV_OUT, buf, bufflen,
				  SES_TIMEOUT, 1, &exec_args);
	if (result)
		sdev_printk(KERN_ERR, sdev, "SEND DIAGNOSTIC result: %8x\n",
			    result);
	return result;
}

static int ses_set_page2_descriptor(struct enclosure_device *edev,
				      struct enclosure_component *ecomp,
				      unsigned char *desc)
{
	int i, j, count = 0, descriptor = ecomp->number;
	struct scsi_device *sdev = to_scsi_device(edev->edev.parent);
	struct ses_device *ses_dev = edev->scratch;
	unsigned char *type_ptr = ses_dev->page1_types;
	unsigned char *desc_ptr = ses_dev->page2 + 8;

	/* Clear everything */
	memset(desc_ptr, 0, ses_dev->page2_len - 8);
	for (i = 0; i < ses_dev->page1_num_types; i++, type_ptr += 4) {
		for (j = 0; j < type_ptr[1]; j++) {
			desc_ptr += 4;
			if (type_ptr[0] != ENCLOSURE_COMPONENT_DEVICE &&
			    type_ptr[0] != ENCLOSURE_COMPONENT_ARRAY_DEVICE)
				continue;
			if (count++ == descriptor) {
				memcpy(desc_ptr, desc, 4);
				/* set select */
				desc_ptr[0] |= 0x80;
				/* clear reserved, just in case */
				desc_ptr[0] &= 0xf0;
			}
		}
	}

	return ses_send_diag(sdev, 2, ses_dev->page2, ses_dev->page2_len);
}

static unsigned char *ses_get_page2_descriptor(struct enclosure_device *edev,
				      struct enclosure_component *ecomp)
{
	int i, j, count = 0, descriptor = ecomp->number;
	struct scsi_device *sdev = to_scsi_device(edev->edev.parent);
	struct ses_device *ses_dev = edev->scratch;
	unsigned char *type_ptr = ses_dev->page1_types;
	unsigned char *desc_ptr = ses_dev->page2 + 8;

	if (ses_recv_diag(sdev, 2, ses_dev->page2, ses_dev->page2_len))
		return NULL;

	for (i = 0; i < ses_dev->page1_num_types; i++, type_ptr += 4) {
		for (j = 0; j < type_ptr[1]; j++) {
			desc_ptr += 4;
			if (type_ptr[0] != ENCLOSURE_COMPONENT_DEVICE &&
			    type_ptr[0] != ENCLOSURE_COMPONENT_ARRAY_DEVICE)
				continue;
			if (count++ == descriptor)
				return desc_ptr;
		}
	}
	return NULL;
}

/* For device slot and array device slot elements, byte 3 bit 6
 * is "fault sensed" while byte 3 bit 5 is "fault reqstd". As this
 * code stands these bits are shifted 4 positions right so in
 * sysfs they will appear as bits 2 and 1 respectively. Strange. */
static void ses_get_fault(struct enclosure_device *edev,
			  struct enclosure_component *ecomp)
{
	unsigned char *desc;

	if (!ses_page2_supported(edev)) {
		ecomp->fault = 0;
		return;
	}
	desc = ses_get_page2_descriptor(edev, ecomp);
	if (desc)
		ecomp->fault = (desc[3] & 0x60) >> 4;
}

static int ses_set_fault(struct enclosure_device *edev,
			  struct enclosure_component *ecomp,
			 enum enclosure_component_setting val)
{
	unsigned char desc[4];
	unsigned char *desc_ptr;

	if (!ses_page2_supported(edev))
		return -EINVAL;

	desc_ptr = ses_get_page2_descriptor(edev, ecomp);

	if (!desc_ptr)
		return -EIO;

	init_device_slot_control(desc, ecomp, desc_ptr);

	switch (val) {
	case ENCLOSURE_SETTING_DISABLED:
		desc[3] &= 0xdf;
		break;
	case ENCLOSURE_SETTING_ENABLED:
		desc[3] |= 0x20;
		break;
	default:
		/* SES doesn't do the SGPIO blink settings */
		return -EINVAL;
	}

	return ses_set_page2_descriptor(edev, ecomp, desc);
}

static void ses_get_status(struct enclosure_device *edev,
			   struct enclosure_component *ecomp)
{
	unsigned char *desc;

	if (!ses_page2_supported(edev)) {
		ecomp->status = 0;
		return;
	}
	desc = ses_get_page2_descriptor(edev, ecomp);
	if (desc)
		ecomp->status = (desc[0] & 0x0f);
}

static void ses_get_locate(struct enclosure_device *edev,
			   struct enclosure_component *ecomp)
{
	unsigned char *desc;

	if (!ses_page2_supported(edev)) {
		ecomp->locate = 0;
		return;
	}
	desc = ses_get_page2_descriptor(edev, ecomp);
	if (desc)
		ecomp->locate = (desc[2] & 0x02) ? 1 : 0;
}

static int ses_set_locate(struct enclosure_device *edev,
			  struct enclosure_component *ecomp,
			  enum enclosure_component_setting val)
{
	unsigned char desc[4];
	unsigned char *desc_ptr;

	if (!ses_page2_supported(edev))
		return -EINVAL;

	desc_ptr = ses_get_page2_descriptor(edev, ecomp);

	if (!desc_ptr)
		return -EIO;

	init_device_slot_control(desc, ecomp, desc_ptr);

	switch (val) {
	case ENCLOSURE_SETTING_DISABLED:
		desc[2] &= 0xfd;
		break;
	case ENCLOSURE_SETTING_ENABLED:
		desc[2] |= 0x02;
		break;
	default:
		/* SES doesn't do the SGPIO blink settings */
		return -EINVAL;
	}
	return ses_set_page2_descriptor(edev, ecomp, desc);
}

static int ses_set_active(struct enclosure_device *edev,
			  struct enclosure_component *ecomp,
			  enum enclosure_component_setting val)
{
	unsigned char desc[4];
	unsigned char *desc_ptr;

	if (!ses_page2_supported(edev))
		return -EINVAL;

	desc_ptr = ses_get_page2_descriptor(edev, ecomp);

	if (!desc_ptr)
		return -EIO;

	init_device_slot_control(desc, ecomp, desc_ptr);

	switch (val) {
	case ENCLOSURE_SETTING_DISABLED:
		desc[2] &= 0x7f;
		ecomp->active = 0;
		break;
	case ENCLOSURE_SETTING_ENABLED:
		desc[2] |= 0x80;
		ecomp->active = 1;
		break;
	default:
		/* SES doesn't do the SGPIO blink settings */
		return -EINVAL;
	}
	return ses_set_page2_descriptor(edev, ecomp, desc);
}

static int ses_show_id(struct enclosure_device *edev, char *buf)
{
	struct ses_device *ses_dev = edev->scratch;
	unsigned long long id = get_unaligned_be64(ses_dev->page1+8+4);

	return sprintf(buf, "%#llx\n", id);
}

static void ses_get_power_status(struct enclosure_device *edev,
				 struct enclosure_component *ecomp)
{
	unsigned char *desc;

	if (!ses_page2_supported(edev)) {
		ecomp->power_status = 0;
		return;
	}

	desc = ses_get_page2_descriptor(edev, ecomp);
	if (desc)
		ecomp->power_status = (desc[3] & 0x10) ? 0 : 1;
}

static int ses_set_power_status(struct enclosure_device *edev,
				struct enclosure_component *ecomp,
				int val)
{
	unsigned char desc[4];
	unsigned char *desc_ptr;

	if (!ses_page2_supported(edev))
		return -EINVAL;

	desc_ptr = ses_get_page2_descriptor(edev, ecomp);

	if (!desc_ptr)
		return -EIO;

	init_device_slot_control(desc, ecomp, desc_ptr);

	switch (val) {
	/* power = 1 is device_off = 0 and vice versa */
	case 0:
		desc[3] |= 0x10;
		break;
	case 1:
		desc[3] &= 0xef;
		break;
	default:
		return -EINVAL;
	}
	ecomp->power_status = val;
	return ses_set_page2_descriptor(edev, ecomp, desc);
}

static struct enclosure_component_callbacks ses_enclosure_callbacks = {
	.get_fault		= ses_get_fault,
	.set_fault		= ses_set_fault,
	.get_status		= ses_get_status,
	.get_locate		= ses_get_locate,
	.set_locate		= ses_set_locate,
	.get_power_status	= ses_get_power_status,
	.set_power_status	= ses_set_power_status,
	.set_active		= ses_set_active,
	.show_id		= ses_show_id,
};

struct ses_host_edev {
	struct Scsi_Host *shost;
	struct enclosure_device *edev;
};

#if 0
int ses_match_host(struct enclosure_device *edev, void *data)
{
	struct ses_host_edev *sed = data;
	struct scsi_device *sdev;

	if (!scsi_is_sdev_device(edev->edev.parent))
		return 0;

	sdev = to_scsi_device(edev->edev.parent);

	if (sdev->host != sed->shost)
		return 0;

	sed->edev = edev;
	return 1;
}
#endif  /*  0  */

static int ses_process_descriptor(struct enclosure_component *ecomp,
				   unsigned char *desc, int max_desc_len)
{
	int eip = desc[0] & 0x10;
	int invalid = desc[0] & 0x80;
	enum scsi_protocol proto = desc[0] & 0x0f;
	u64 addr = 0;
	int slot = -1;
	struct ses_component *scomp = ecomp->scratch;
	unsigned char *d;

	if (invalid) {
		scomp->addr = 0;
		scomp->protocol = -1;
		return 0;
	}

	switch ((int)proto) {
	case SCSI_PROTOCOL_ATA:
		if (max_desc_len < (eip ? 12 : 8))
			return 1;
		d = desc + 4;
		if (eip) {
			slot = get_unaligned_be32(d);
			d = desc + 8;
		}
		addr = get_unaligned_be32(d) + 1;
		break;
	case SCSI_PROTOCOL_FCP:
		if (eip) {
			if (max_desc_len <= 7)
				return 1;
			d = desc + 4;
			slot = d[3];
		}
		break;
	case SCSI_PROTOCOL_SAS:

		if (eip) {
			if (max_desc_len <= 27)
				return 1;
			d = desc + 4;
			slot = d[3];
			d = desc + 8;
		} else {
			if (max_desc_len <= 23)
				return 1;
			d = desc + 4;
		}


		/* only take the phy0 addr */
		addr = (u64)d[12] << 56 |
			(u64)d[13] << 48 |
			(u64)d[14] << 40 |
			(u64)d[15] << 32 |
			(u64)d[16] << 24 |
			(u64)d[17] << 16 |
			(u64)d[18] << 8 |
			(u64)d[19];
		break;
	case SCSI_PROTOCOL_PCIE:
		/* the header, the device information and one port */
		if (!eip || max_desc_len < 80)
			return 1;

		d = desc + 4;
		u8 num_ports = d[0];

		if (num_ports == 0 || (d[1] & 0xE0) != 0x20)
			return 1;

		slot = d[3];
		unsigned char *port_desc = d + 68;

		if (port_desc[0] & 0x02) {
			u8 bus = port_desc[4];
			u8 devfn = port_desc[5];
			addr = ((u16)bus << 8) | devfn;
		}
		break;
	default:
		/* FIXME: Need to add more protocols than just SAS */
		break;
	}
	ecomp->slot = slot;
	scomp->addr = addr;
	scomp->protocol = proto;

	return 0;
}

struct efd {
	u64 addr;
	struct device *dev;
	int protocol;
};

static int ses_enclosure_find_by_addr(struct enclosure_device *edev,
				      struct efd *efd)
{
	struct ses_device *ses_dev = edev->scratch;
	struct ses_component *scomp;
	int i, found = 0;

	mutex_lock(&ses_dev->lock);
	for (i = 0; i < edev->components; i++) {
		scomp = edev->component[i].scratch;
		if (scomp->protocol != efd->protocol || scomp->addr != efd->addr)
			continue;

		/* if the device has moved, drop the link to its previous slot */
		if (edev->component[i].dev != efd->dev)
			enclosure_remove_device(edev, efd->dev);
		if (enclosure_add_device(edev, i, efd->dev) == 0)
			kobject_uevent(&efd->dev->kobj, KOBJ_CHANGE);
		found = 1;
		break;
	}
	mutex_unlock(&ses_dev->lock);
	return found;
}

#define INIT_ALLOC_SIZE 32

/*
 * After a fresh SES read updates every component's scomp->addr, any slot
 * whose address went back to zero is now empty. Drop the stale binding so
 * sysfs (/sys/class/enclosure/.../<slot>/device/...) reflects reality. The
 * add path in ses_enclosure_find_by_addr is the only place bindings are
 * created during polling; without this symmetric teardown a hot relocation
 * leaves the source slot permanently pointing at the moved disk.
 */
static void ses_remove_stale_components(struct enclosure_device *edev)
{
	int i;

	for (i = 0; i < edev->components; i++) {
		struct enclosure_component *ecomp = &edev->component[i];
		struct ses_component *scomp = ecomp->scratch;

		if (ecomp->dev && scomp->addr == 0)
			enclosure_remove_device(edev, ecomp->dev);
	}
}

/* The size of page 10 according to its header. */
static int ses_page10_size(struct ses_device *ses_dev)
{
	return get_unaligned_be16(&ses_dev->page10[2]) + 4;
}

/*
 * Return how much of page 10 arrived in ses_dev->page10 by a read that left
 * @resid bytes of the buffer unfilled, or 0 if there is no usable page.
 */
static int ses_page10_valid(struct ses_device *ses_dev, int resid)
{
	int xfer = ses_dev->page10_len - resid;
	int len;

	/* the page is at least its 8-byte header */
	if (resid < 0 || xfer < 8)
		return 0;
	len = ses_page10_size(ses_dev);
	return len >= 8 ? min(len, xfer) : 0;
}

/*
 * Re-read page 10, and once more into a larger buffer if it has grown since
 * the buffer was sized. If some of the page is still missing, the part that
 * arrived is used and the other slots keep what they had.
 */
static void ses_read_page10(struct scsi_device *sdev,
			    struct ses_device *ses_dev)
{
	unsigned char *buf;
	int len, resid = 0;

	ses_dev->page10_valid = 0;
	if (__ses_recv_diag(sdev, 10, ses_dev->page10, ses_dev->page10_len,
			    &resid))
		return;
	ses_dev->page10_valid = ses_page10_valid(ses_dev, resid);
	/* the allocation length is 16 bits */
	len = min_t(int, ses_page10_size(ses_dev), U16_MAX);
	if (len <= ses_dev->page10_len)
		return;

	buf = kzalloc(len, GFP_KERNEL);
	if (!buf)
		return;
	if (__ses_recv_diag(sdev, 10, buf, len, &resid)) {
		kfree(buf);
		return;
	}
	kfree(ses_dev->page10);
	ses_dev->page10 = buf;
	ses_dev->page10_len = len;
	ses_dev->page10_valid = ses_page10_valid(ses_dev, resid);
}

static void ses_enclosure_data_process(struct enclosure_device *edev,
				       struct scsi_device *sdev,
				       int create)
{
	u32 result;
	unsigned char *buf = NULL, *type_ptr, *desc_ptr, *addl_desc_ptr = NULL;
	int i, j, page7_len, len, components;
	struct ses_device *ses_dev = edev->scratch;
	int types = ses_dev->page1_num_types;
	unsigned char *hdr_buf = kzalloc(INIT_ALLOC_SIZE, GFP_KERNEL);
	bool addr_refreshed = false;

	mutex_lock(&ses_dev->lock);
	if (!hdr_buf)
		goto simple_populate;

	/* re-read page 10, unless ses_intf_add() has just read all of it */
	if (ses_dev->page10 &&
	    !(create && ses_dev->page10_valid == ses_page10_size(ses_dev))) {
		ses_read_page10(sdev, ses_dev);
		addr_refreshed = ses_dev->page10_valid;
	}
	/* Page 7 for the descriptors is optional */
	result = ses_recv_diag(sdev, 7, hdr_buf, INIT_ALLOC_SIZE);
	if (result)
		goto simple_populate;

	page7_len = len = (hdr_buf[2] << 8) + hdr_buf[3] + 4;
	/* add 1 for trailing '\0' we'll use */
	buf = kzalloc(len + 1, GFP_KERNEL);
	if (!buf)
		goto simple_populate;
	result = ses_recv_diag(sdev, 7, buf, len);
	if (result) {
 simple_populate:
		kfree(buf);
		buf = NULL;
		desc_ptr = NULL;
		len = 0;
		page7_len = 0;
	} else {
		desc_ptr = buf + 8;
		len = (desc_ptr[2] << 8) + desc_ptr[3];
		/* skip past overall descriptor */
		desc_ptr += len + 4;
	}
	if (!create)
		spin_lock(&edev->enc_lock);
	if (ses_dev->page10_valid > 9)
		addl_desc_ptr = ses_dev->page10 + 8;
	type_ptr = ses_dev->page1_types;
	components = 0;
	for (i = 0; i < types; i++, type_ptr += 4) {
		for (j = 0; j < type_ptr[1]; j++) {
			char *name = NULL;
			struct enclosure_component *ecomp;
			int max_desc_len;

			if (desc_ptr) {
				if (desc_ptr + 3 >= buf + page7_len) {
					desc_ptr = NULL;
				} else {
					len = (desc_ptr[2] << 8) + desc_ptr[3];
					desc_ptr += 4;
					if (desc_ptr + len > buf + page7_len)
						desc_ptr = NULL;
					else {
						/* Add trailing zero - pushes into
						 * reserved space */
						desc_ptr[len] = '\0';
						name = desc_ptr;
					}
				}
			}
			if (type_ptr[0] == ENCLOSURE_COMPONENT_DEVICE ||
			    type_ptr[0] == ENCLOSURE_COMPONENT_ARRAY_DEVICE) {

				if (create)
					ecomp =	enclosure_component_alloc(
						edev,
						components++,
						type_ptr[0],
						name);
				else if (components < edev->components)
					ecomp = &edev->component[components++];
				else
					ecomp = ERR_PTR(-EINVAL);

				if (!IS_ERR(ecomp)) {
					if (addl_desc_ptr) {
						max_desc_len = ses_dev->page10_valid -
						    (addl_desc_ptr - ses_dev->page10);
						if (ses_process_descriptor(ecomp,
						    addl_desc_ptr,
						    max_desc_len))
							addl_desc_ptr = NULL;
					}
					if (create)
						enclosure_component_register(
							ecomp);
				}
			}
			if (desc_ptr)
				desc_ptr += len;

			if (addl_desc_ptr &&
			    /* only find additional descriptions for specific devices */
			    (type_ptr[0] == ENCLOSURE_COMPONENT_DEVICE ||
			     type_ptr[0] == ENCLOSURE_COMPONENT_ARRAY_DEVICE ||
			     type_ptr[0] == ENCLOSURE_COMPONENT_SAS_EXPANDER ||
			     /* these elements are optional */
			     type_ptr[0] == ENCLOSURE_COMPONENT_SCSI_TARGET_PORT ||
			     type_ptr[0] == ENCLOSURE_COMPONENT_SCSI_INITIATOR_PORT ||
			     type_ptr[0] == ENCLOSURE_COMPONENT_CONTROLLER_ELECTRONICS)) {
				addl_desc_ptr += addl_desc_ptr[1] + 2;
				if (addl_desc_ptr + 1 >= ses_dev->page10 + ses_dev->page10_valid)
					addl_desc_ptr = NULL;
			}
		}
	}
	if (!create)
		spin_unlock(&edev->enc_lock);
	kfree(buf);
	kfree(hdr_buf);

	/*
	 * Only prune bindings when we actually got a fresh page 10 read on
	 * a refresh call. Skip it on create (no bindings exist yet) and when
	 * SES was unreachable (scomp->addr values would be stale and could
	 * cause us to unbind a slot that is still occupied).
	 */
	if (!create && addr_refreshed)
		ses_remove_stale_components(edev);
	mutex_unlock(&ses_dev->lock);
}

static int ses_get_enclosure_pci_domain(struct enclosure_device *edev)
{
	struct scsi_device *sdev = to_scsi_device(edev->edev.parent);
	struct device *dev = scsi_get_device(sdev->host);

	if (dev && dev_is_pci(dev)) {
		struct pci_dev *pdev = to_pci_dev(dev);
		return pci_domain_nr(pdev->bus);
	}
	return 0;
}

static int find_nvme_controller(struct device *dev, void *data)
{
	struct device **ctrl_dev = data;
	if (dev->class && strcmp(dev->class->name, "nvme") == 0) {
		*ctrl_dev = dev;
		return 1; /* Stop iteration */
	}
	return 0; /* Continue iteration */
}

static struct device *get_nvme_controller_device(struct pci_dev *pdev)
{
	struct device *nvme_ctrl_dev = NULL;
	device_for_each_child(&pdev->dev, &nvme_ctrl_dev, find_nvme_controller);
	return nvme_ctrl_dev;
}

static void ses_match_nvme_to_enclosure(struct enclosure_device *edev, struct pci_dev *pdev)
{
	struct device *ctrl_dev;
	struct scsi_device *edev_sdev = to_scsi_device(edev->edev.parent);
	struct efd efd = {
		.addr = 0,
		.protocol = -1,
	};

	ses_enclosure_data_process(edev, edev_sdev, 0);
	if (ses_get_enclosure_pci_domain(edev) != pci_domain_nr(pdev->bus))
		return;

	ctrl_dev = get_nvme_controller_device(pdev);
	if (!ctrl_dev)
		return;

	efd.addr = ((u16)pdev->bus->number << 8) | pdev->devfn;
	efd.dev = ctrl_dev;
	efd.protocol = SCSI_PROTOCOL_PCIE;

	ses_enclosure_find_by_addr(edev, &efd);
}

static void ses_match_nvme_slots_to_enclosure(struct enclosure_device *edev)
{
	int i;
	int enclosure_domain = ses_get_enclosure_pci_domain(edev);
	struct ses_device *ses_dev = edev->scratch;

	for (i = 0; i < edev->components; i++) {
		struct ses_component *scomp = edev->component[i].scratch;
		struct pci_dev *pdev;
		struct device *ctrl_dev;

		if (scomp->protocol != SCSI_PROTOCOL_PCIE)
			continue;

		int bus = (scomp->addr >> 8) & 0xFF;
		int devfn = scomp->addr & 0xFF;

		pdev = pci_get_domain_bus_and_slot(enclosure_domain, bus, devfn);
		if (!pdev || pdev->class != PCI_CLASS_STORAGE_EXPRESS)
			goto put_dev;

		if (!pdev->dev.driver || strcmp(pdev->dev.driver->name, "nvme") != 0)
			goto put_dev;

		/* ctrl_dev is not referenced, so do not sleep before it is linked */
		mutex_lock(&ses_dev->lock);
		ctrl_dev = get_nvme_controller_device(pdev);
		if (ctrl_dev)
			if (enclosure_add_device(edev, i, ctrl_dev) == 0)
				kobject_uevent(&ctrl_dev->kobj, KOBJ_CHANGE);
		mutex_unlock(&ses_dev->lock);

put_dev:
		pci_dev_put(pdev);
	}
}

static void ses_match_to_enclosure(struct enclosure_device *edev,
				   struct scsi_device *sdev,
				   int refresh)
{
	struct scsi_device *edev_sdev = to_scsi_device(edev->edev.parent);
	struct efd efd = {
		.addr = 0,
		.protocol = -1,
	};

	if (refresh)
		ses_enclosure_data_process(edev, edev_sdev, 0);

	if (scsi_is_sas_rphy(sdev->sdev_target->dev.parent)) {
		efd.addr = sas_get_address(sdev);
		efd.protocol = SCSI_PROTOCOL_SAS;
	} else if (scsi_is_ata(sdev)) {
		efd.addr = sdev->host->host_no + 1;
		efd.protocol = SCSI_PROTOCOL_ATA;
	} else {
		const unsigned char *d;
		const struct scsi_vpd *vpd_pg83;
		rcu_read_lock();
		if ((vpd_pg83 = rcu_dereference(sdev->vpd_pg83)) != NULL) {
			d = vpd_pg83->data + 4;
			while (d + 12 <= vpd_pg83->data + vpd_pg83->len) {
				enum scsi_protocol proto = d[0] >> 4;
				u8 code_set = d[0] & 0x0f;
				u8 piv = d[1] & 0x80;
				u8 assoc = (d[1] & 0x30) >> 4;
				u8 type = d[1] & 0x0f;
				u8 len = d[3];
				if (piv && code_set == 1 && assoc == 1 && proto ==
				    SCSI_PROTOCOL_SAS && type == 3 && len == 8) {
					efd.addr = get_unaligned_be64(&d[4]);
					efd.protocol = proto;
					break;
				}
				d += len + 4;
			}
		}
		rcu_read_unlock();
	}

	if (efd.addr) {
		efd.dev = &sdev->sdev_gendev;

		ses_enclosure_find_by_addr(edev, &efd);
	}
}

static int poll_task_cb(void *arg)
{
	struct enclosure_device *edev = (struct enclosure_device*) arg;
	struct scsi_device *sdev = to_scsi_device(edev->edev.parent);
	struct scsi_device *tmp_sdev;

	while (!kthread_should_stop()) {
		ses_enclosure_data_process(edev, sdev, 0);

		shost_for_each_device(tmp_sdev, sdev->host) {
			if (tmp_sdev->lun != 0 || scsi_device_enclosure(tmp_sdev))
				continue;
			ses_match_to_enclosure(edev, tmp_sdev, 0);
		}

		ses_match_nvme_slots_to_enclosure(edev);

		if (!kthread_should_stop()) {
			schedule_timeout_interruptible(
				    msecs_to_jiffies(SES_POLL_PERIOD_S * 1000));
		}
	}
	return (0);
}

static int ses_intf_add(struct device *cdev)
{
	struct scsi_device *sdev = to_scsi_device(cdev->parent);
	struct scsi_device *tmp_sdev;
	unsigned char *buf = NULL, *hdr_buf, *type_ptr, page;
	struct ses_device *ses_dev;
	u32 result;
	int i, types, len, resid = 0, components = 0;
	int err = -ENOMEM;
	int num_enclosures;
	struct enclosure_device *edev;
	struct ses_component *scomp = NULL;

	if (!scsi_device_enclosure(sdev)) {
		/* not an enclosure, but might be in one */
		if (scsi_is_ahci(sdev)) {
			struct ata_port *ap = ata_shost_to_port(sdev->host);
			struct ahci_host_priv *hpriv = ap->host->private_data;
			struct Scsi_Host *shost = hpriv->em_shost;

			edev = enclosure_find(&shost->shost_gendev, NULL);
			if (edev)
				ses_match_to_enclosure(edev, sdev, 1);
		} else {
			struct enclosure_device *prev = NULL;

			while ((edev = enclosure_find(&sdev->host->shost_gendev, prev)) != NULL) {
				ses_match_to_enclosure(edev, sdev, 1);
				prev = edev;
			}
		}
		return -ENODEV;
	}

	/* TYPE_ENCLOSURE prints a message in probe */
	if (sdev->type != TYPE_ENCLOSURE)
		sdev_printk(KERN_NOTICE, sdev, "Embedded Enclosure Device\n");

	ses_dev = kzalloc(sizeof(*ses_dev), GFP_KERNEL);
	hdr_buf = kzalloc(INIT_ALLOC_SIZE, GFP_KERNEL);
	if (!hdr_buf || !ses_dev)
		goto err_init_free;
	mutex_init(&ses_dev->lock);

	page = 1;
	result = ses_recv_diag(sdev, page, hdr_buf, INIT_ALLOC_SIZE);
	if (result)
		goto recv_failed;

	len = (hdr_buf[2] << 8) + hdr_buf[3] + 4;
	buf = kzalloc(len, GFP_KERNEL);
	if (!buf)
		goto err_free;

	result = ses_recv_diag(sdev, page, buf, len);
	if (result)
		goto recv_failed;

	types = 0;

	/* we always have one main enclosure and the rest are referred
	 * to as secondary subenclosures */
	num_enclosures = buf[1] + 1;

	/* begin at the enclosure descriptor */
	type_ptr = buf + 8;
	/* skip all the enclosure descriptors */
	for (i = 0; i < num_enclosures && type_ptr < buf + len; i++) {
		types += type_ptr[2];
		type_ptr += type_ptr[3] + 4;
	}

	ses_dev->page1_types = type_ptr;
	ses_dev->page1_num_types = types;

	for (i = 0; i < types && type_ptr < buf + len; i++, type_ptr += 4) {
		if (type_ptr[0] == ENCLOSURE_COMPONENT_DEVICE ||
		    type_ptr[0] == ENCLOSURE_COMPONENT_ARRAY_DEVICE)
			components += type_ptr[1];
	}

	ses_dev->page1 = buf;
	ses_dev->page1_len = len;
	buf = NULL;

	page = 2;
	result = ses_recv_diag(sdev, page, hdr_buf, INIT_ALLOC_SIZE);
	if (result)
		goto page2_not_supported;

	len = (hdr_buf[2] << 8) + hdr_buf[3] + 4;
	buf = kzalloc(len, GFP_KERNEL);
	if (!buf)
		goto err_free;

	/* make sure getting page 2 actually works */
	result = ses_recv_diag(sdev, 2, buf, len);
	if (result)
		goto recv_failed;
	ses_dev->page2 = buf;
	ses_dev->page2_len = len;
	buf = NULL;

	/* The additional information page --- allows us
	 * to match up the devices */
	page = 10;
	result = ses_recv_diag(sdev, page, hdr_buf, INIT_ALLOC_SIZE);
	if (!result) {

		len = (hdr_buf[2] << 8) + hdr_buf[3] + 4;
		/* the allocation length is 16 bits */
		len = min_t(int, len, U16_MAX);
		buf = kzalloc(len, GFP_KERNEL);
		if (!buf)
			goto err_free;

		result = __ses_recv_diag(sdev, page, buf, len, &resid);
		if (result)
			goto recv_failed;
		ses_dev->page10 = buf;
		ses_dev->page10_len = len;
		ses_dev->page10_valid = ses_page10_valid(ses_dev, resid);
		buf = NULL;
	}
page2_not_supported:
	if (components > 0) {
		scomp = kcalloc(components, sizeof(struct ses_component), GFP_KERNEL);
		if (!scomp)
			goto err_free;
	}

	edev = enclosure_register(cdev->parent, dev_name(&sdev->sdev_gendev),
				  components, &ses_enclosure_callbacks);
	if (IS_ERR(edev)) {
		err = PTR_ERR(edev);
		goto err_free;
	}

	kfree(hdr_buf);

	spin_lock_init(&edev->enc_lock);
	edev->scratch = ses_dev;
	for (i = 0; i < components; i++)
		edev->component[i].scratch = scomp + i;

	ses_enclosure_data_process(edev, sdev, 1);

	/* see if there are any devices matching before
	 * we found the enclosure */
	if (scsi_is_ahciem(sdev)) {
		for (i = 0; i < components; i++) {
			struct ses_component *tmp_scomp;
			struct Scsi_Host *tmp_shost;

			tmp_scomp = edev->component[i].scratch;
			if (!tmp_scomp->addr)
				continue;
			tmp_shost = scsi_host_lookup(tmp_scomp->addr - 1);
			shost_for_each_device(tmp_sdev, tmp_shost) {
				struct device *tmp_dev = &tmp_sdev->sdev_gendev;

				if (enclosure_add_device(edev, i, tmp_dev) == 0)
					kobject_uevent(&tmp_dev->kobj, KOBJ_CHANGE);
				break; /* there is only one device */
			}
			scsi_host_put(tmp_shost);
		}
		edev->poll_task = NULL;
	} else {
		edev->poll_task = kthread_create(poll_task_cb, (void *)edev,
			    dev_name(&sdev->sdev_gendev));
		if (!IS_ERR(edev->poll_task))
			wake_up_process(edev->poll_task);
		else
			edev->poll_task = NULL;
	}

	return 0;

 recv_failed:
	sdev_printk(KERN_ERR, sdev, "Failed to get diagnostic page 0x%x\n",
		    page);
	err = -ENODEV;
 err_free:
	kfree(buf);
	kfree(scomp);
	kfree(ses_dev->page10);
	kfree(ses_dev->page2);
	kfree(ses_dev->page1);
	mutex_destroy(&ses_dev->lock);
 err_init_free:
	kfree(ses_dev);
	kfree(hdr_buf);
	sdev_printk(KERN_ERR, sdev, "Failed to bind enclosure %d\n", err);
	return err;
}

static int ses_remove(struct device *dev)
{
	return 0;
}

static void ses_intf_remove_component(struct scsi_device *sdev)
{
	struct enclosure_device *edev, *prev = NULL;
	struct Scsi_Host *shost;

	if (scsi_is_ahci(sdev)) {
		struct ata_port *ap = ata_shost_to_port(sdev->host);
		struct ahci_host_priv *hpriv = ap->host->private_data;

		shost = hpriv->em_shost;
	} else
		shost = sdev->host;

	while ((edev = enclosure_find(&shost->shost_gendev, prev)) != NULL) {
		prev = edev;
		if (!enclosure_remove_device(edev, &sdev->sdev_gendev))
			break;
	}
	if (edev)
		put_device(&edev->edev);
}

static void ses_intf_remove_enclosure(struct scsi_device *sdev)
{
	struct enclosure_device *edev;
	struct ses_device *ses_dev;

	/*  exact match to this enclosure */
	edev = enclosure_find(&sdev->sdev_gendev, NULL);
	if (!edev)
		return;

	if (edev->poll_task) {
		kthread_stop(edev->poll_task);
		edev->poll_task = NULL;
	}

	/* enclosure_unregister() sets ->cb to NULL callbacks, preventing any
	 * further SES driver calls. It removes enclosure sysfs entries,
	 * eliminating the race window. edev remains valid as we hold a ref;
	 * it will be freed in enclosure_release() via our put_device() below.
	 */
	enclosure_unregister(edev);

	ses_dev = edev->scratch;
	edev->scratch = NULL;

	kfree(ses_dev->page10);
	kfree(ses_dev->page1);
	kfree(ses_dev->page2);
	mutex_destroy(&ses_dev->lock);
	kfree(ses_dev);

	if (edev->components)
		kfree(edev->component[0].scratch);

	/* Drop last reference from enclosure_find() */
	put_device(&edev->edev);
}

static void ses_intf_remove(struct device *cdev)
{
	struct scsi_device *sdev = to_scsi_device(cdev->parent);

	if (!scsi_device_enclosure(sdev))
		ses_intf_remove_component(sdev);
	else
		ses_intf_remove_enclosure(sdev);
}

static struct class_interface ses_interface = {
	.add_dev	= ses_intf_add,
	.remove_dev	= ses_intf_remove,
};

static struct scsi_driver ses_template = {
	.gendrv = {
		.name		= "ses",
		.probe		= ses_probe,
		.remove		= ses_remove,
	},
};

/* NVMe hotplug support */
static int match_nvme_to_enclosure(struct enclosure_device *edev, void *data)
{
	struct pci_dev *pdev = (struct pci_dev *)data;
	ses_match_nvme_to_enclosure(edev, pdev);
	return 0; /* Continue iteration */
}

static int remove_nvme_from_enclosure(struct enclosure_device *edev, void *data)
{
	struct pci_dev *pdev = (struct pci_dev *)data;
	struct device *ctrl_dev;

	ctrl_dev = get_nvme_controller_device(pdev);
	if (ctrl_dev)
		enclosure_remove_device(edev, ctrl_dev);
	return 0; /* Continue iteration */
}

static int nvme_ses_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	struct device *dev = data;
	struct pci_dev *pdev = to_pci_dev(dev);

	if (pdev->class != PCI_CLASS_STORAGE_EXPRESS)
		return NOTIFY_DONE;

	switch (action) {
	case BUS_NOTIFY_BOUND_DRIVER:
		if (pdev->dev.driver && strcmp(pdev->dev.driver->name, "nvme") == 0)
			enclosure_for_each_device(match_nvme_to_enclosure, pdev);
		break;
	case BUS_NOTIFY_UNBIND_DRIVER:
		if (pdev->dev.driver && strcmp(pdev->dev.driver->name, "nvme") == 0)
			enclosure_for_each_device(remove_nvme_from_enclosure, pdev);
		break;
	}
	return NOTIFY_OK;
}

static struct notifier_block nvme_ses_notifier = {
	.notifier_call = nvme_ses_notify,
};

static int __init ses_init(void)
{
	int err;

	err = scsi_register_interface(&ses_interface);
	if (err)
		return err;

	err = scsi_register_driver(&ses_template.gendrv);
	if (err)
		goto out_unreg;

	err = bus_register_notifier(&pci_bus_type, &nvme_ses_notifier);
	if (err)
		goto out_unreg_driver;

	return 0;

 out_unreg_driver:
	scsi_unregister_driver(&ses_template.gendrv);
 out_unreg:
	scsi_unregister_interface(&ses_interface);
	return err;
}

static void __exit ses_exit(void)
{
	bus_unregister_notifier(&pci_bus_type, &nvme_ses_notifier);
	scsi_unregister_driver(&ses_template.gendrv);
	scsi_unregister_interface(&ses_interface);
}

module_init(ses_init);
module_exit(ses_exit);

MODULE_ALIAS_SCSI_DEVICE(TYPE_ENCLOSURE);

MODULE_AUTHOR("James Bottomley");
MODULE_DESCRIPTION("SCSI Enclosure Services (ses) driver");
MODULE_LICENSE("GPL v2");
