/*
 * instance.c -- which volumes the driver attaches to.
 *
 * SOURCE BUILT UNSIGNED WITH THE WDK IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.
 *
 * Attaching is the scope decision. The driver attaches only to:
 *   - network volumes behind MUP (SMB shares, WebDAV, RDP client drives), and
 *   - disk volumes whose storage bus is USB, SD, MMC or 1394, or which the
 *     storage stack marks removable.
 * Everything else -- the system disk, internal data disks, optical media --
 * gets no instance, so a fault in this driver cannot touch I/O there. A
 * smaller blast radius than "every volume, then filter in the callback" is
 * the point of doing it here rather than per operation.
 *
 * Known gaps, stated rather than hidden: an external disk on eSATA or a
 * Thunderbolt NVMe enclosure reports a bus type that is also used for
 * internal disks, and is not classified removable. Device-control rules in
 * the agent can still see it through monitoring.
 */
#include "dssone_minifilter.h"
#include <ntddstor.h>

static BOOLEAN DsIsRemovableVolume(_In_ PFLT_VOLUME Volume, _Out_ PDS_UTF8 Serial);
static VOID DsQueryStorage(_In_ PDEVICE_OBJECT Device, _Out_ PBOOLEAN Removable, _Out_ PDS_UTF8 Serial);
static NTSTATUS DsVolumeName(_In_ PFLT_VOLUME Volume, _Out_ PDS_UTF8 Out);

#ifdef ALLOC_PRAGMA
#pragma alloc_text(PAGE, DsInstanceSetup)
#pragma alloc_text(PAGE, DsInstanceQueryTeardown)
#pragma alloc_text(PAGE, DsIsRemovableVolume)
#pragma alloc_text(PAGE, DsQueryStorage)
#pragma alloc_text(PAGE, DsVolumeName)
#endif

NTSTATUS FLTAPI DsInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    NTSTATUS status;
    DS_VOLUME_KIND kind;
    DS_UTF8 serial = { NULL, 0 };
    PDS_INSTANCE_CONTEXT ctx = NULL;

    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();

    switch (VolumeDeviceType) {
    case FILE_DEVICE_NETWORK_FILE_SYSTEM:
        /* Since Windows 7 every redirector sits behind MUP, and MUP is the
         * one network volume a minifilter attaches to. */
        if (VolumeFilesystemType != FLT_FSTYPE_MUP) {
            return STATUS_FLT_DO_NOT_ATTACH;
        }
        kind = DsVolumeNetwork;
        break;

    case FILE_DEVICE_DISK_FILE_SYSTEM:
        if (VolumeFilesystemType == FLT_FSTYPE_RAW) {
            return STATUS_FLT_DO_NOT_ATTACH;
        }
        if (!DsIsRemovableVolume(FltObjects->Volume, &serial)) {
            DsFreeUtf8(&serial);
            return STATUS_FLT_DO_NOT_ATTACH;
        }
        kind = DsVolumeRemovable;
        break;

    default:
        /* CD-ROM file systems, tape, and anything else. */
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    status = FltAllocateContext(g_Ds.Filter, FLT_INSTANCE_CONTEXT, sizeof(DS_INSTANCE_CONTEXT),
                                PagedPool, (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status)) {
        DsFreeUtf8(&serial);
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Kind = kind;
    ctx->Serial = serial; /* ownership moves to the context */
    (void)DsVolumeName(FltObjects->Volume, &ctx->VolumeName); /* empty on failure */

    status = FltSetInstanceContext(FltObjects->Instance, FLT_SET_CONTEXT_KEEP_IF_EXISTS, ctx, NULL);
    /* On failure the cleanup callback frees the strings when the last
     * reference goes. */
    FltReleaseContext(ctx);

    /* An instance with no context would ask nothing; better not to attach. */
    return NT_SUCCESS(status) ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
}

NTSTATUS FLTAPI DsInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();
    /* Manual detach (fltmc detach) is allowed: same reasoning as unload. */
    return STATUS_SUCCESS;
}

VOID FLTAPI DsInstanceContextCleanup(_In_ PFLT_CONTEXT Context, _In_ FLT_CONTEXT_TYPE ContextType)
{
    PDS_INSTANCE_CONTEXT ctx = (PDS_INSTANCE_CONTEXT)Context;

    if (ContextType != FLT_INSTANCE_CONTEXT || ctx == NULL) {
        return;
    }
    DsFreeUtf8(&ctx->VolumeName);
    DsFreeUtf8(&ctx->Serial);
}

static BOOLEAN DsIsRemovableVolume(_In_ PFLT_VOLUME Volume, _Out_ PDS_UTF8 Serial)
{
    NTSTATUS status;
    FLT_VOLUME_PROPERTIES props;
    ULONG returned = 0;
    PDEVICE_OBJECT disk = NULL;
    BOOLEAN removable = FALSE;
    BOOLEAN busRemovable = FALSE;

    PAGED_CODE();

    Serial->Buffer = NULL;
    Serial->Length = 0;

    /* The fixed part is filled even when the names do not fit, which is the
     * STATUS_BUFFER_OVERFLOW case; the names are not needed here. */
    status = FltGetVolumeProperties(Volume, &props, sizeof(props), &returned);
    if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
        if (FlagOn(props.DeviceCharacteristics, FILE_REMOVABLE_MEDIA)) {
            removable = TRUE;
        }
    }

    /* Many USB disks are not "removable media" to the storage stack; the
     * bus type is the reliable signal, and the same query yields the serial
     * number device-control rules match on. */
    status = FltGetDiskDeviceObject(Volume, &disk);
    if (NT_SUCCESS(status)) {
        DsQueryStorage(disk, &busRemovable, Serial);
        ObDereferenceObject(disk);
    }

    return removable || busRemovable;
}

/*
 * IOCTL_STORAGE_QUERY_PROPERTY / StorageDeviceProperty, synchronously, at
 * PASSIVE_LEVEL (instance setup is always at PASSIVE_LEVEL).
 *
 * Every offset in the returned descriptor is checked against the number of
 * bytes the device actually returned before it is followed; a device is free
 * to return a short or nonsensical descriptor.
 */
static VOID DsQueryStorage(_In_ PDEVICE_OBJECT Device, _Out_ PBOOLEAN Removable, _Out_ PDS_UTF8 Serial)
{
    const ULONG cap = 1024;
    STORAGE_PROPERTY_QUERY query;
    PSTORAGE_DEVICE_DESCRIPTOR desc;
    IO_STATUS_BLOCK iosb;
    KEVENT event;
    PIRP irp;
    NTSTATUS status;

    PAGED_CODE();

    *Removable = FALSE;
    Serial->Buffer = NULL;
    Serial->Length = 0;

    desc = (PSTORAGE_DEVICE_DESCRIPTOR)ExAllocatePoolZero(NonPagedPoolNx, cap, DS_TAG_STORAGE);
    if (desc == NULL) {
        return;
    }

    RtlZeroMemory(&query, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildDeviceIoControlRequest(IOCTL_STORAGE_QUERY_PROPERTY, Device,
                                        &query, sizeof(query), desc, cap,
                                        FALSE, &event, &iosb);
    if (irp == NULL) {
        ExFreePoolWithTag(desc, DS_TAG_STORAGE);
        return;
    }

    status = IoCallDriver(Device, irp);
    if (status == STATUS_PENDING) {
        (void)KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }

    if (NT_SUCCESS(status) &&
        iosb.Information >= RTL_SIZEOF_THROUGH_FIELD(STORAGE_DEVICE_DESCRIPTOR, BusType) &&
        iosb.Information <= cap) {

        switch (desc->BusType) {
        case BusTypeUsb:
        case BusTypeSd:
        case BusTypeMmc:
        case BusType1394:
            *Removable = TRUE;
            break;
        default:
            break;
        }
        if (desc->RemovableMedia) {
            *Removable = TRUE;
        }

        if (desc->SerialNumberOffset != 0 && desc->SerialNumberOffset < iosb.Information) {
            PCUCHAR s = (PCUCHAR)desc + desc->SerialNumberOffset;
            ULONG max = (ULONG)iosb.Information - desc->SerialNumberOffset;
            ULONG start = 0, end = 0, i;

            while (end < max && s[end] != '\0') {
                end++;
            }
            while (start < end && s[start] == ' ') {
                start++;
            }
            while (end > start && s[end - 1] == ' ') {
                end--;
            }
            if (end > start) {
                Serial->Buffer = (PCHAR)ExAllocatePoolZero(PagedPool, end - start, DS_TAG_STRING);
                if (Serial->Buffer != NULL) {
                    /* Printable ASCII only: the wire carries UTF-8 and some
                     * devices put arbitrary bytes here. */
                    for (i = start; i < end; i++) {
                        UCHAR c = s[i];
                        Serial->Buffer[i - start] = (CHAR)((c >= 0x20 && c < 0x7f) ? c : '?');
                    }
                    Serial->Length = end - start;
                }
            }
        }
    }

    ExFreePoolWithTag(desc, DS_TAG_STORAGE);
}

static NTSTATUS DsVolumeName(_In_ PFLT_VOLUME Volume, _Out_ PDS_UTF8 Out)
{
    NTSTATUS status;
    ULONG needed = 0;
    UNICODE_STRING name;

    PAGED_CODE();

    Out->Buffer = NULL;
    Out->Length = 0;

    status = FltGetVolumeName(Volume, NULL, &needed);
    if (status != STATUS_BUFFER_TOO_SMALL || needed == 0 || needed > MAXUSHORT) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    name.Buffer = (PWCH)ExAllocatePoolZero(PagedPool, needed, DS_TAG_STRING);
    if (name.Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    name.Length = 0;
    name.MaximumLength = (USHORT)needed;

    status = FltGetVolumeName(Volume, &name, NULL);
    if (NT_SUCCESS(status)) {
        status = DsUtf8FromUnicode(&name, Out);
    }
    ExFreePoolWithTag(name.Buffer, DS_TAG_STRING);
    return status;
}
