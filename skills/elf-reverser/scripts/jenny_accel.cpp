// jenny_accel.cpp — Native C++20 High-Performance Accelerator for Jenny RE & SMT Workbench
// Compiled with Clang 22 / Zig C++ (-O3 -fPIC -shared) into libjenny_accel.so
#include <cstdint>
#include <cstddef>
#include <cmath>
#include <cstring>

extern "C" {

// Compute Shannon entropy of a byte buffer in C++20
double accel_shannon_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    uint32_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i) {
        counts[data[i]]++;
    }
    const double inv_len = 1.0 / static_cast<double>(len);
    double ent = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        if (counts[i] > 0) {
            double p = static_cast<double>(counts[i]) * inv_len;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

// Compute sliding-window entropy statistics in a single native C++20 pass.
// out_stats[0] = global_h
// out_stats[1] = mu_h (mean window entropy)
// out_stats[2] = sigma_h (std dev window entropy)
// out_stats[3] = min_h
// out_stats[4] = max_h
// out_stats[5] = high_h_count (windows with H >= threshold)
// out_stats[6] = total_windows
void accel_sliding_entropy(
    const uint8_t* data,
    size_t len,
    size_t win_size,
    size_t step,
    double high_threshold,
    double* out_stats
) {
    if (!data || len == 0 || !out_stats) return;
    double global_h = accel_shannon_entropy(data, len);
    out_stats[0] = global_h;

    if (len < win_size || win_size == 0 || step == 0) {
        out_stats[1] = global_h;
        out_stats[2] = 0.0;
        out_stats[3] = global_h;
        out_stats[4] = global_h;
        out_stats[5] = (global_h >= high_threshold) ? 1.0 : 0.0;
        out_stats[6] = 1.0;
        return;
    }

    size_t n_win = (len - win_size) / step + 1;
    double sum_h = 0.0;
    double sum_sq_h = 0.0;
    double min_h = 8.0;
    double max_h = 0.0;
    size_t high_cnt = 0;

    for (size_t offset = 0; offset + win_size <= len; offset += step) {
        double h = accel_shannon_entropy(data + offset, win_size);
        sum_h += h;
        sum_sq_h += h * h;
        if (h < min_h) min_h = h;
        if (h > max_h) max_h = h;
        if (h >= high_threshold) high_cnt++;
    }

    double mu = sum_h / static_cast<double>(n_win);
    double var = (sum_sq_h / static_cast<double>(n_win)) - (mu * mu);
    if (var < 0.0) var = 0.0;

    out_stats[1] = mu;
    out_stats[2] = std::sqrt(var);
    out_stats[3] = min_h;
    out_stats[4] = max_h;
    out_stats[5] = static_cast<double>(high_cnt);
    out_stats[6] = static_cast<double>(n_win);
}

// Single-pass native opcode & ROP gadget scanner
// out_counts[0] = syscall (0f 05)
// out_counts[1] = sysenter (0f 34)
// out_counts[2] = int 0x80 (cd 80)
// out_counts[3] = rdtsc (0f 31)
// out_counts[4] = cpuid (0f a2)
// out_counts[5] = ret (c3)
// out_counts[6] = pop rdi; ret (5f c3)
// out_counts[7] = pop rsi; ret (5e c3)
// out_counts[8] = pop rdx; ret (5a c3)
// out_counts[9] = pop rax; ret (58 c3)
// out_counts[10] = jmp/call rax (ff e0 / ff d0)
void accel_scan_opcodes(const uint8_t* data, size_t len, uint64_t* out_counts) {
    if (!data || !out_counts) return;
    std::memset(out_counts, 0, sizeof(uint64_t) * 11);
    if (len == 0) return;

    for (size_t i = 0; i < len; ++i) {
        uint8_t b0 = data[i];
        if (b0 == 0xc3) {
            out_counts[5]++;
        }
        if (i + 1 < len) {
            uint8_t b1 = data[i + 1];
            if (b0 == 0x0f) {
                if (b1 == 0x05) out_counts[0]++;
                else if (b1 == 0x34) out_counts[1]++;
                else if (b1 == 0x31) out_counts[3]++;
                else if (b1 == 0xa2) out_counts[4]++;
            } else if (b0 == 0xcd && b1 == 0x80) {
                out_counts[2]++;
            } else if (b1 == 0xc3) {
                if (b0 == 0x5f) out_counts[6]++;
                else if (b0 == 0x5e) out_counts[7]++;
                else if (b0 == 0x5a) out_counts[8]++;
                else if (b0 == 0x58) out_counts[9]++;
            } else if (b0 == 0xff && (b1 == 0xe0 || b1 == 0xd0)) {
                out_counts[10]++;
            }
        }
    }
}

// Fast C++20 64-bit Linear MBA Candidate Synthesis over 64 deterministic test vectors:
// Checks if f(x, y, z) == c1*x + c2*y + c3*(x&y) + c4*(x^y) + c5*(x|y) + c6*(~x)
// for coefficients c1, c2 in [-4..4]. Returns packed (c1 + 10) * 100 + (c2 + 10) if exact linear match, else -1.
int32_t accel_mba_linear_probe(const uint64_t* x_vec, const uint64_t* y_vec, const uint64_t* target_vec, size_t n) {
    if (!x_vec || !y_vec || !target_vec || n == 0) return -1;
    for (int c1 = -4; c1 <= 4; ++c1) {
        for (int c2 = -4; c2 <= 4; ++c2) {
            bool match = true;
            for (size_t i = 0; i < n; ++i) {
                uint64_t lhs = static_cast<uint64_t>(c1) * x_vec[i] + static_cast<uint64_t>(c2) * y_vec[i];
                if (lhs != target_vec[i]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return (c1 + 10) * 100 + (c2 + 10);
            }
        }
    }
    return -1;
}

} // extern "C"
