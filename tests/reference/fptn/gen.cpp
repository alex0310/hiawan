// Golden-vector generator for the Rust YAFF serializer tests.
//
// It mirrors the serialization order of the upstream generated
// `protocol.yaff.h` and emits reference bytes using the real YAFF headers.
// The vectors are embedded in `src/protocol/yaff.rs` unit tests.
//
// Build (needs the YAFF headers from an OpenWrt host build):
//   g++ -std=c++20 -I <yaff>/include -I <yaff>/include/generated gen.cpp -o gen
//   ./gen

#include <array>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>
#include <yaff/yaff.h>

using namespace yaff;

struct ErrMeta {
    static constexpr std::array<FieldOffset, 3> FLAT_OFFSETS = {0, 4, 8};
    static constexpr std::array<FieldId, 0> DELETED_IDS = {};
    static constexpr std::array<bool, 2> STATIC_FLAGS = {1, 1};
};
struct PktMeta {
    static constexpr std::array<FieldOffset, 3> FLAT_OFFSETS = {0, 4, 8};
    static constexpr std::array<FieldId, 0> DELETED_IDS = {};
    static constexpr std::array<bool, 2> STATIC_FLAGS = {1, 1};
};
struct AssignMeta {
    static constexpr std::array<FieldOffset, 3> FLAT_OFFSETS = {0, 4, 8};
    static constexpr std::array<FieldId, 0> DELETED_IDS = {};
    static constexpr std::array<bool, 2> STATIC_FLAGS = {1, 1};
};
struct BatchMeta {
    static constexpr std::array<FieldOffset, 2> FLAT_OFFSETS = {0, 4};
    static constexpr std::array<FieldId, 0> DELETED_IDS = {};
    static constexpr std::array<bool, 1> STATIC_FLAGS = {1};
};
struct MsgMeta {
    static constexpr std::array<FieldOffset, 7> FLAT_OFFSETS = {0, 4, 8, 12, 16, 20, 24};
    static constexpr std::array<FieldId, 0> DELETED_IDS = {};
    static constexpr std::array<bool, 6> STATIC_FLAGS = {1, 1, 1, 1, 1, 1};
};

struct ErrorMsg; struct IPPacket; struct IPAssignment; struct BatchIPPacket; struct Message;

static InternalOffset<ErrorMsg> ser_error(Serializer& ys, int32_t error_type, InternalOffset<String> msg) {
    ys.StartFlatMessage<ErrMeta>(true, true);
    ys.AddField<String>(2, msg);
    ys.AddField<int32_t>(1, error_type, 0);
    return InternalOffset<ErrorMsg>(ys.FinishFlatMessage());
}

static InternalOffset<IPPacket> ser_packet(Serializer& ys, InternalOffset<String> payload, InternalOffset<String> pad) {
    ys.StartFlatMessage<PktMeta>(true, true);
    ys.AddField<String>(2, pad);
    ys.AddField<String>(1, payload);
    return InternalOffset<IPPacket>(ys.FinishFlatMessage());
}

static InternalOffset<IPAssignment> ser_assign(Serializer& ys, InternalOffset<String> ipv4, InternalOffset<String> ipv6) {
    ys.StartFlatMessage<AssignMeta>(true, true);
    ys.AddField<String>(2, ipv6);
    ys.AddField<String>(1, ipv4);
    return InternalOffset<IPAssignment>(ys.FinishFlatMessage());
}

static InternalOffset<BatchIPPacket> ser_batch(Serializer& ys, const std::vector<std::string>& blobs) {
    std::vector<InternalOffset<String>> offs;
    offs.reserve(blobs.size());
    for (const auto& b : blobs) offs.push_back(ys.SerializeString(std::string_view(b)));
    InternalOffset<Array<InternalOffset<String>>> arr = ys.SerializeArray(offs.data(), offs.size());
    ys.StartFlatMessage<BatchMeta>(true, true);
    ys.AddField<::yaff::Array<InternalOffset<String>>>(1, arr);
    return InternalOffset<BatchIPPacket>(ys.FinishFlatMessage());
}

static std::vector<uint8_t> build_inner_packet(const std::string& payload, const std::string& pad) {
    Serializer ys;
    ys.Reset();
    InternalOffset<String> p = ys.SerializeString(std::string_view(payload));
    InternalOffset<String> d = pad.empty() ? InternalOffset<String>(0) : ys.SerializeString(std::string_view(pad));
    auto pkt = ser_packet(ys, p, d);
    ys.StartFlatMessage<MsgMeta>(false, true);
    ys.AddField<BatchIPPacket>(6, 0);
    ys.AddField<IPAssignment>(5, 0);
    ys.AddField<IPPacket>(4, pkt);
    ys.AddField<ErrorMsg>(3, 0);
    ys.AddField<int32_t>(2, 1, 0);   // MSG_IP_PACKET
    ys.AddField<int32_t>(1, 1, 0);   // protocol_version
    auto msg = ys.FinishFlatMessage();
    ys.Finish(InternalOffset<Message>(msg));
    auto seg = ys.Release();
    const uint8_t* p2 = reinterpret_cast<const uint8_t*>(seg.Data());
    return std::vector<uint8_t>(p2, p2 + seg.Size());
}

static std::vector<uint8_t> build_batch(const std::vector<std::string>& payloads) {
    std::vector<std::string> blobs;
    for (auto& pl : payloads) {
        auto b = build_inner_packet(pl, "");
        blobs.emplace_back(reinterpret_cast<const char*>(b.data()), b.size());
    }
    Serializer ys;
    ys.Reset();
    auto batch = ser_batch(ys, blobs);
    ys.StartFlatMessage<MsgMeta>(false, true);
    ys.AddField<BatchIPPacket>(6, batch);
    ys.AddField<IPAssignment>(5, 0);
    ys.AddField<IPPacket>(4, 0);
    ys.AddField<ErrorMsg>(3, 0);
    ys.AddField<int32_t>(2, 3, 0);   // MSG_BATCH_IP_PACKET
    ys.AddField<int32_t>(1, 1, 0);
    auto msg = ys.FinishFlatMessage();
    ys.Finish(InternalOffset<Message>(msg));
    auto seg = ys.Release();
    const uint8_t* p2 = reinterpret_cast<const uint8_t*>(seg.Data());
    return std::vector<uint8_t>(p2, p2 + seg.Size());
}

static std::vector<uint8_t> build_assign(const std::string& ipv4, const std::string& ipv6) {
    Serializer ys;
    ys.Reset();
    InternalOffset<String> a4 = ys.SerializeString(std::string_view(ipv4));
    InternalOffset<String> a6 = ys.SerializeString(std::string_view(ipv6));
    auto asg = ser_assign(ys, a4, a6);
    ys.StartFlatMessage<MsgMeta>(false, true);
    ys.AddField<BatchIPPacket>(6, 0);
    ys.AddField<IPAssignment>(5, asg);
    ys.AddField<IPPacket>(4, 0);
    ys.AddField<ErrorMsg>(3, 0);
    ys.AddField<int32_t>(2, 2, 0);   // MSG_IP_ASSIGNMENT
    ys.AddField<int32_t>(1, 1, 0);
    auto msg = ys.FinishFlatMessage();
    ys.Finish(InternalOffset<Message>(msg));
    auto seg = ys.Release();
    const uint8_t* p2 = reinterpret_cast<const uint8_t*>(seg.Data());
    return std::vector<uint8_t>(p2, p2 + seg.Size());
}

static std::vector<uint8_t> build_error(const std::string& msg) {
    Serializer ys;
    ys.Reset();
    InternalOffset<String> m = ys.SerializeString(std::string_view(msg));
    auto err = ser_error(ys, 2, m);
    ys.StartFlatMessage<MsgMeta>(false, true);
    ys.AddField<BatchIPPacket>(6, 0);
    ys.AddField<IPAssignment>(5, 0);
    ys.AddField<IPPacket>(4, 0);
    ys.AddField<ErrorMsg>(3, err);
    ys.AddField<int32_t>(2, 0, 0);   // MSG_ERROR
    ys.AddField<int32_t>(1, 1, 0);
    auto off = ys.FinishFlatMessage();
    ys.Finish(InternalOffset<Message>(off));
    auto seg = ys.Release();
    const uint8_t* p2 = reinterpret_cast<const uint8_t*>(seg.Data());
    return std::vector<uint8_t>(p2, p2 + seg.Size());
}

static void dump(const char* name, const std::vector<uint8_t>& v) {
    printf("%s len=%zu\n", name, v.size());
    for (size_t i = 0; i < v.size(); ++i) printf("%02x ", v[i]);
    printf("\n");
}

int main() {
    dump("assign", build_assign(std::string("\x0a\x00\x00\x02", 4),
                                std::string("\xfd\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02", 16)));
    dump("inner_packet_hello", build_inner_packet("hello", ""));
    dump("batch_hello", build_batch({"hello"}));
    dump("batch_two", build_batch({"hello", "world!!"}));
    return 0;
}
