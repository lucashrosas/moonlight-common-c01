// Sunshine01 lab extension: client-side latency timeline.
//
// Records two kinds of events in a small ring buffer that the client app polls:
//   - input_sent: every input packet handed to the control stream, with an FNV-1a hash of
//                 its plaintext bytes so the host log can match the same packet
//   - time_sync:  clock-sync replies from a Sunshine01 host (control type 0x5510), with the
//                 four timestamps needed to align the client and host clocks
//   - display_pacing: screen reports sent to a Sunshine01 host (control type 0x5511), see
//                 LiSs01SendDisplayPacing()
// Nothing is recorded unless the app turns the timeline on with LiSs01SetTimelineEnabled().

#include "Limelight-internal.h"

#define SS01_RING_SIZE 4096
#define SS01_TIME_SYNC_MAGIC 0x54313053 // "S01T" little endian

typedef enum {
    SS01_EVENT_INPUT_SENT,
    SS01_EVENT_TIME_SYNC,
    SS01_EVENT_DISPLAY_PACING,
} SS01_EVENT_TYPE;

typedef struct {
    SS01_EVENT_TYPE type;
    uint64_t timeUs;
    union {
        struct {
            uint64_t queuedUs;
            uint32_t hash;
            uint32_t magic;
            uint32_t size;
        } input;
        struct {
            uint32_t seq;
            uint64_t t1;
            int64_t t2;
            int64_t t3;
            uint64_t t4;
            char hostSessionId[17];
        } sync;
        struct {
            uint32_t seq;
            uint32_t displayPeriodNs;
            uint32_t tickPeriodNs;
            int32_t leadMedianUs;
            int32_t leadSpreadUs;
            uint16_t samples;
            uint16_t framesDecoded;
            uint16_t framesRendered;
            bool sent;
        } pacing;
    } u;
} SS01_EVENT;

static PLT_MUTEX ss01Mutex;
static bool ss01MutexReady;
static volatile bool ss01Enabled;
static SS01_EVENT ss01Ring[SS01_RING_SIZE];
static unsigned int ss01Head;   // next write
static unsigned int ss01Count;  // events waiting
static uint64_t ss01Dropped;
static uint32_t ss01NextSeq;
static uint32_t ss01NextPacingSeq;

void LiSs01SetTimelineEnabled(bool enabled) {
    ss01Enabled = enabled;
}

bool LiSs01IsTimelineEnabled(void) {
    return ss01Enabled;
}

void Ss01InitializeTimeline(void) {
    if (!ss01MutexReady && PltCreateMutex(&ss01Mutex) == 0) {
        ss01MutexReady = true;
    }
    if (ss01MutexReady) {
        PltLockMutex(&ss01Mutex);
        ss01Head = 0;
        ss01Count = 0;
        ss01Dropped = 0;
        ss01NextSeq = 1;
        ss01NextPacingSeq = 1;
        PltUnlockMutex(&ss01Mutex);
    }
}

void Ss01DestroyTimeline(void) {
    // The mutex is kept for the life of the process: the app may still be polling from
    // its writer thread while the connection is torn down.
    if (ss01MutexReady) {
        PltLockMutex(&ss01Mutex);
        ss01Count = 0;
        PltUnlockMutex(&ss01Mutex);
    }
}

static void pushEvent(const SS01_EVENT* event) {
    if (!ss01MutexReady) {
        return;
    }
    PltLockMutex(&ss01Mutex);
    ss01Ring[ss01Head] = *event;
    ss01Head = (ss01Head + 1) % SS01_RING_SIZE;
    if (ss01Count < SS01_RING_SIZE) {
        ss01Count++;
    }
    else {
        // The app stopped polling for a while; the oldest event was overwritten.
        ss01Dropped++;
    }
    PltUnlockMutex(&ss01Mutex);
}

static uint32_t fnv1a(const unsigned char* data, int length) {
    uint32_t hash = 2166136261u;
    for (int i = 0; i < length; i++) {
        hash ^= data[i];
        hash *= 16777619u;
    }
    return hash;
}

void Ss01RecordInputSent(const void* packet, int length, uint64_t queuedUs) {
    SS01_EVENT event;
    const unsigned char* bytes = (const unsigned char*)packet;

    if (!ss01Enabled || packet == NULL || length < 8) {
        return;
    }

    memset(&event, 0, sizeof(event));
    event.type = SS01_EVENT_INPUT_SENT;
    event.timeUs = PltGetMicroseconds();
    event.u.input.queuedUs = queuedUs;
    event.u.input.hash = fnv1a(bytes, length);
    event.u.input.magic = (uint32_t)bytes[4] | ((uint32_t)bytes[5] << 8) | ((uint32_t)bytes[6] << 16) | ((uint32_t)bytes[7] << 24);
    event.u.input.size = (uint32_t)length;
    pushEvent(&event);
}

static uint32_t readLe32(const unsigned char* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t readLe64(const unsigned char* p) {
    return (uint64_t)readLe32(p) | ((uint64_t)readLe32(p + 4) << 32);
}

int Ss01BuildTimeSyncRequest(unsigned char* payload, int length) {
    uint32_t seq;
    uint64_t now;

    if (length < 16) {
        return 0;
    }

    seq = ss01NextSeq++;
    now = PltGetMicroseconds();
    for (int i = 0; i < 4; i++) {
        payload[i] = (unsigned char)(SS01_TIME_SYNC_MAGIC >> (8 * i));
        payload[4 + i] = (unsigned char)(seq >> (8 * i));
    }
    for (int i = 0; i < 8; i++) {
        payload[8 + i] = (unsigned char)(now >> (8 * i));
    }
    return 16;
}

void Ss01HandleTimeSyncReply(const unsigned char* payload, int length, uint64_t receiveUs) {
    SS01_EVENT event;

    if (!ss01Enabled) {
        return;
    }
    if (length < 48 || readLe32(payload) != SS01_TIME_SYNC_MAGIC) {
        Limelog("Sunshine01: ignoring malformed clock-sync reply (%d bytes)\n", length);
        return;
    }

    memset(&event, 0, sizeof(event));
    event.type = SS01_EVENT_TIME_SYNC;
    event.timeUs = receiveUs;
    event.u.sync.seq = readLe32(payload + 4);
    event.u.sync.t1 = readLe64(payload + 8);
    event.u.sync.t2 = (int64_t)readLe64(payload + 16);
    event.u.sync.t3 = (int64_t)readLe64(payload + 24);
    event.u.sync.t4 = receiveUs;

    // Keep only plain id characters so the JSON output can never be broken by the host.
    for (int i = 0, j = 0; i < 16; i++) {
        char c = (char)payload[32 + i];
        if (c == 0) {
            break;
        }
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_') {
            event.u.sync.hostSessionId[j++] = c;
        }
    }
    pushEvent(&event);
}

static void writeLe16(unsigned char* p, uint16_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
}

static void writeLe32(unsigned char* p, uint32_t v) {
    for (int i = 0; i < 4; i++) {
        p[i] = (unsigned char)(v >> (8 * i));
    }
}

int Ss01BuildDisplayPacingReport(unsigned char* payload, int length, uint32_t* seqOut,
                                 uint32_t displayPeriodNs, uint32_t tickPeriodNs,
                                 int32_t leadMedianUs, int32_t leadSpreadUs,
                                 uint16_t samples, uint16_t framesDecoded, uint16_t framesRendered) {
    uint32_t seq;

    if (length < SS01_DISPLAY_PACING_SIZE) {
        return 0;
    }

    if (ss01MutexReady) {
        PltLockMutex(&ss01Mutex);
    }
    seq = ss01NextPacingSeq++;
    if (ss01MutexReady) {
        PltUnlockMutex(&ss01Mutex);
    }

    memset(payload, 0, SS01_DISPLAY_PACING_SIZE);
    writeLe32(payload + 0, SS01_DISPLAY_PACING_MAGIC);
    writeLe16(payload + 4, SS01_DISPLAY_PACING_VERSION);
    writeLe16(payload + 6, 0x0001); // on-screen timestamps available
    writeLe32(payload + 8, seq);
    writeLe32(payload + 12, displayPeriodNs);
    writeLe32(payload + 16, tickPeriodNs);
    writeLe32(payload + 20, (uint32_t)leadMedianUs);
    writeLe32(payload + 24, (uint32_t)leadSpreadUs);
    writeLe16(payload + 28, samples);
    writeLe16(payload + 30, framesDecoded);
    writeLe16(payload + 32, framesRendered);
    // payload[34..35] reserved, zero
    *seqOut = seq;
    return SS01_DISPLAY_PACING_SIZE;
}

void Ss01RecordDisplayPacing(uint32_t seq, uint32_t displayPeriodNs, uint32_t tickPeriodNs,
                             int32_t leadMedianUs, int32_t leadSpreadUs,
                             uint16_t samples, uint16_t framesDecoded, uint16_t framesRendered, bool sent) {
    SS01_EVENT event;

    if (!ss01Enabled) {
        return;
    }

    memset(&event, 0, sizeof(event));
    event.type = SS01_EVENT_DISPLAY_PACING;
    event.timeUs = PltGetMicroseconds();
    event.u.pacing.seq = seq;
    event.u.pacing.displayPeriodNs = displayPeriodNs;
    event.u.pacing.tickPeriodNs = tickPeriodNs;
    event.u.pacing.leadMedianUs = leadMedianUs;
    event.u.pacing.leadSpreadUs = leadSpreadUs;
    event.u.pacing.samples = samples;
    event.u.pacing.framesDecoded = framesDecoded;
    event.u.pacing.framesRendered = framesRendered;
    event.u.pacing.sent = sent;
    pushEvent(&event);
}

int LiSs01PollTimelineEvents(char* buffer, int bufferSize) {
    int written = 0;

    if (buffer == NULL || bufferSize <= 0 || !ss01MutexReady) {
        return 0;
    }
    buffer[0] = 0;

    PltLockMutex(&ss01Mutex);
    if (ss01Dropped > 0) {
        int n = snprintf(buffer, bufferSize, "{\"t_us\":%llu,\"type\":\"timeline_overflow\",\"dropped\":%llu}\n",
                         (unsigned long long)PltGetMicroseconds(), (unsigned long long)ss01Dropped);
        if (n > 0 && n < bufferSize) {
            written = n;
            ss01Dropped = 0;
        }
    }
    while (ss01Count > 0) {
        unsigned int index = (ss01Head + SS01_RING_SIZE - ss01Count) % SS01_RING_SIZE;
        const SS01_EVENT* e = &ss01Ring[index];
        char line[256];
        int n;

        if (e->type == SS01_EVENT_INPUT_SENT) {
            n = snprintf(line, sizeof(line),
                         "{\"t_us\":%llu,\"type\":\"input_sent\",\"t_queued_us\":%llu,\"hash\":\"%08x\",\"magic\":\"%08x\",\"size\":%u}\n",
                         (unsigned long long)e->timeUs, (unsigned long long)e->u.input.queuedUs,
                         e->u.input.hash, e->u.input.magic, e->u.input.size);
        }
        else if (e->type == SS01_EVENT_DISPLAY_PACING) {
            n = snprintf(line, sizeof(line),
                         "{\"t_us\":%llu,\"type\":\"display_pacing\",\"seq\":%u,\"display_period_ns\":%u,\"tick_period_ns\":%u,\"lead_us\":%d,\"lead_spread_us\":%d,\"samples\":%u,\"decoded\":%u,\"rendered\":%u,\"sent\":%s}\n",
                         (unsigned long long)e->timeUs, e->u.pacing.seq, e->u.pacing.displayPeriodNs,
                         e->u.pacing.tickPeriodNs, (int)e->u.pacing.leadMedianUs, (int)e->u.pacing.leadSpreadUs,
                         (unsigned)e->u.pacing.samples, (unsigned)e->u.pacing.framesDecoded,
                         (unsigned)e->u.pacing.framesRendered, e->u.pacing.sent ? "true" : "false");
        }
        else {
            n = snprintf(line, sizeof(line),
                         "{\"t_us\":%llu,\"type\":\"time_sync\",\"seq\":%u,\"t1\":%llu,\"t2\":%lld,\"t3\":%lld,\"t4\":%llu,\"host_session_id\":\"%s\"}\n",
                         (unsigned long long)e->timeUs, e->u.sync.seq, (unsigned long long)e->u.sync.t1,
                         (long long)e->u.sync.t2, (long long)e->u.sync.t3, (unsigned long long)e->u.sync.t4,
                         e->u.sync.hostSessionId);
        }
        if (n <= 0 || written + n >= bufferSize) {
            break; // the rest goes out on the next poll
        }
        memcpy(buffer + written, line, n);
        written += n;
        buffer[written] = 0;
        ss01Count--;
    }
    PltUnlockMutex(&ss01Mutex);
    return written;
}
