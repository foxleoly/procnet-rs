use aya_ebpf::{
    EbpfContext as _,
    helpers::{bpf_get_socket_cookie, bpf_probe_read_kernel, bpf_skb_load_bytes},
    macros::{cgroup_skb, map},
    maps::{Array, LruHashMap, PerCpuArray, RingBuf},
    programs::SkBuffContext,
};
use procnet_types::{HANDSHAKE_LIMIT, HandshakeChunk};

#[map]
static SOCKET_COOKIE_OFFSET: Array<u32> = Array::with_max_entries(1, 0);

#[derive(Clone, Copy)]
#[repr(C)]
struct Flow {
    start: u32,
    captured: u32,
}

#[map]
static HANDSHAKE_FLOWS: LruHashMap<u64, Flow> = LruHashMap::with_max_entries(8192, 0);

#[repr(C)]
struct Event {
    header: HandshakeChunk,
    payload: [u8; HANDSHAKE_LIMIT],
}

#[map]
static HANDSHAKE_SCRATCH: PerCpuArray<Event> = PerCpuArray::with_max_entries(1, 0);

#[map]
static HANDSHAKES: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

#[inline(always)]
pub fn socket_cookie(sk: u64) -> u64 {
    match SOCKET_COOKIE_OFFSET.get(0).copied() {
        Some(offset) if offset != 0 => unsafe {
            bpf_probe_read_kernel((sk + u64::from(offset)) as *const u64).unwrap_or(0)
        },
        _ => 0,
    }
}

#[cgroup_skb(egress)]
fn capture_handshake(ctx: SkBuffContext) -> i32 {
    let _ = capture(&ctx);
    1 // Passive observer. Allow the packet even if capture fails.
}

#[inline(always)]
fn capture(ctx: &SkBuffContext) -> Option<()> {
    let tcp_offset = tcp_offset(ctx)?;
    let tcp = ctx.load::<[u8; 20]>(tcp_offset).ok()?;
    let tcp_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_len < 20 {
        return None;
    }
    let data_offset = tcp_offset + tcp_len;
    let syn = tcp[13] & 2 != 0;
    if !syn && ctx.len() <= data_offset as u32 {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]).wrapping_add(u32::from(syn));
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    if cookie == 0 {
        return None;
    }
    // Only client-initiated TCP connections. Keep the original sequence on a retransmitted SYN.
    if syn && tcp[13] & 16 == 0 {
        let _ = HANDSHAKE_FLOWS.insert(&cookie, &Flow { start: seq, captured: 0 }, 1);
    }
    let flow = unsafe { *HANDSHAKE_FLOWS.get_ptr(&cookie)? };
    let offset = seq.wrapping_sub(flow.start);
    let skip = flow.captured.checked_sub(offset)?;
    let available = ctx.len().checked_sub(data_offset as u32)?.checked_sub(skip)?;
    let len = available.min((HANDSHAKE_LIMIT as u32).checked_sub(flow.captured)?);
    if len == 0 || len > HANDSHAKE_LIMIT as u32 {
        return None;
    }
    let start = data_offset as u32 + skip;
    if flow.captured == 0 {
        let first = ctx.load::<u8>(start as usize).ok()?;
        if first != 22 && !first.is_ascii_uppercase() {
            let _ = HANDSHAKE_FLOWS.insert(&cookie, &Flow { captured: HANDSHAKE_LIMIT as u32, ..flow }, 0);
            return None;
        }
    }

    let event = HANDSHAKE_SCRATCH.get_ptr_mut(0)?;
    unsafe {
        if bpf_skb_load_bytes(ctx.as_ptr(), start, (&raw mut (*event).payload).cast(), len) != 0 {
            return None;
        }
        (*event).header = HandshakeChunk { socket_cookie: cookie, offset: flow.captured, len };
        let bytes = core::slice::from_raw_parts(event.cast::<u8>(), size_of::<HandshakeChunk>() + len as usize);
        HANDSHAKES.output(bytes, 0).ok()?;
    }
    let _ = HANDSHAKE_FLOWS.insert(&cookie, &Flow { captured: flow.captured + len, ..flow }, 0);
    Some(())
}

#[inline(always)]
fn tcp_offset(ctx: &SkBuffContext) -> Option<usize> {
    let ip = ctx.load::<[u8; 20]>(0).ok()?;
    match ip[0] >> 4 {
        4 if ip[9] == 6 && ip[6] & 0x3f == 0 && ip[7] == 0 => {
            let len = usize::from(ip[0] & 15) * 4;
            (len >= 20).then_some(len)
        }
        6 => {
            let mut next = ip[6];
            let mut offset = 40;
            for _ in 0..4 {
                if next == 6 {
                    return Some(offset);
                }
                if !matches!(next, 0 | 43 | 60) {
                    return None;
                }
                let ext = ctx.load::<[u8; 2]>(offset).ok()?;
                next = ext[0];
                offset += (usize::from(ext[1]) + 1) * 8;
            }
            (next == 6).then_some(offset)
        }
        _ => None,
    }
}
