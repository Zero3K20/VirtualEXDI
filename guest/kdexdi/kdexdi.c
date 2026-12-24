/* SPDX-License-Identifier: MIT
 * ReactOS _WINKD_ transport for a guest observed externally through EXDI.
 * The kernel logs KdPrint before consulting transport presence. There is
 * no in-guest KD peer to acknowledge packets or answer state changes.
 */
#include "../kdcom/kddll.h"
#include <arc/arc.h>

NTSTATUS NTAPI KdDebuggerInitialize0(PLOADER_PARAMETER_BLOCK LoaderBlock)
{
    UNREFERENCED_PARAMETER(LoaderBlock);
    KD_DEBUGGER_NOT_PRESENT = TRUE;
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI KdDebuggerInitialize1(PLOADER_PARAMETER_BLOCK LoaderBlock)
{
    UNREFERENCED_PARAMETER(LoaderBlock);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI KdD0Transition(VOID) { return STATUS_SUCCESS; }
NTSTATUS NTAPI KdD3Transition(VOID) { return STATUS_SUCCESS; }

NTSTATUS NTAPI KdSave(BOOLEAN SleepTransition)
{
    UNREFERENCED_PARAMETER(SleepTransition);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI KdRestore(BOOLEAN SleepTransition)
{
    UNREFERENCED_PARAMETER(SleepTransition);
    return STATUS_SUCCESS;
}

KDP_STATUS NTAPI
KdReceivePacket(ULONG PacketType, PSTRING Header, PSTRING Data,
                PULONG DataLength, PKD_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(PacketType);
    UNREFERENCED_PARAMETER(Header);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(Context);
    if (DataLength) *DataLength = 0;
    return KDP_PACKET_TIMEOUT;
}

VOID NTAPI
KdSendPacket(ULONG PacketType, PSTRING Header, PSTRING Data, PKD_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(PacketType);
    UNREFERENCED_PARAMETER(Header);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(Context);
    /* KdpSendWaitContinue checks this before entering its receive loop. */
    KD_DEBUGGER_NOT_PRESENT = TRUE;
    SharedUserData->KdDebuggerEnabled &= ~0x02;
}

#ifdef EXDI_KD_COMPAT
#include "../kddll/kddllcompat.c"
#endif
