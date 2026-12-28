#pragma once

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <deque>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#endif

namespace dumpsym {

class ProgressUI {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    explicit ProgressUI(size_t total_tasks)
        : total_tasks_(total_tasks),
          overall_start_(Clock::now()),
          last_render_(Clock::now() - std::chrono::seconds(1)) {
#ifdef _WIN32
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (hOut != INVALID_HANDLE_VALUE && GetConsoleMode(hOut, &mode)) {
            if (SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
                vt_enabled_ = true;
            }
        }
#else
        vt_enabled_ = true;
#endif
    }

    ~ProgressUI() {
        finish();
    }

    ProgressUI(const ProgressUI&) = delete;
    ProgressUI& operator=(const ProgressUI&) = delete;

    bool vt_enabled() const { return vt_enabled_; }

    // Format byte count (e.g. "1.85 MB", "512.0 KB", "800 B")
    static std::string format_bytes(uint64_t bytes) {
        char buf[64];
        if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
            std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
        } else if (bytes >= 1024ULL * 1024ULL) {
            std::snprintf(buf, sizeof(buf), "%.2f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
        } else if (bytes >= 1024ULL) {
            std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
        } else {
            std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
        }
        return buf;
    }

    // Format transfer rate (e.g. "4.20 MB/s", "512.0 KB/s")
    static std::string format_speed(double bytes_per_sec) {
        char buf[64];
        if (bytes_per_sec >= 1024.0 * 1024.0 * 1024.0) {
            std::snprintf(buf, sizeof(buf), "%.2f GB/s", bytes_per_sec / (1024.0 * 1024.0 * 1024.0));
        } else if (bytes_per_sec >= 1024.0 * 1024.0) {
            std::snprintf(buf, sizeof(buf), "%.2f MB/s", bytes_per_sec / (1024.0 * 1024.0));
        } else if (bytes_per_sec >= 1024.0) {
            std::snprintf(buf, sizeof(buf), "%.1f KB/s", bytes_per_sec / 1024.0);
        } else {
            std::snprintf(buf, sizeof(buf), "%.0f B/s", std::max(0.0, bytes_per_sec));
        }
        return buf;
    }

    // Format duration (e.g. "0.4s", "12.5s", "01:25", "1:05:12")
    static std::string format_duration(double seconds) {
        if (seconds < 0.0) seconds = 0.0;
        char buf[32];
        if (seconds < 60.0) {
            std::snprintf(buf, sizeof(buf), "%.1fs", seconds);
        } else {
            uint64_t total_sec = static_cast<uint64_t>(seconds);
            uint64_t h = total_sec / 3600;
            uint64_t m = (total_sec % 3600) / 60;
            uint64_t s = total_sec % 60;
            if (h > 0) {
                std::snprintf(buf, sizeof(buf), "%llu:%02llu:%02llu",
                              static_cast<unsigned long long>(h),
                              static_cast<unsigned long long>(m),
                              static_cast<unsigned long long>(s));
            } else {
                std::snprintf(buf, sizeof(buf), "%02llu:%02llu",
                              static_cast<unsigned long long>(m),
                              static_cast<unsigned long long>(s));
            }
        }
        return buf;
    }

    // Update live progress for an active download slot.
    void update_transfer(uint64_t transfer_id,
                         const std::string& filename,
                         uint64_t downloaded_bytes,
                         uint64_t total_bytes,
                         int active_chunks = 1,
                         bool reset = false) {
        std::lock_guard<std::mutex> lock(mutex_);
        TimePoint now = Clock::now();
        auto& item = active_[transfer_id];
        if (item.filename.empty() || reset) {
            item.filename = filename;
            item.initial_bytes = downloaded_bytes;
            item.downloaded_bytes = downloaded_bytes;
            item.start_time = now;
            item.last_update = now;
            item.samples.clear();
            item.samples.emplace_back(now, downloaded_bytes);
        } else {
            // In multi-chunk mode, concurrent chunk threads can invoke progress_cb slightly
            // out of order; keep downloaded_bytes monotonic so we never falsely reset timers.
            if (downloaded_bytes > item.downloaded_bytes) {
                item.downloaded_bytes = downloaded_bytes;
            }
            if (item.samples.empty() ||
                std::chrono::duration<double>(now - item.samples.back().first).count() >= 0.1) {
                item.samples.emplace_back(now, item.downloaded_bytes);
            }
            while (item.samples.size() > 2 &&
                   std::chrono::duration<double>(now - item.samples.front().first).count() > 1.2) {
                item.samples.pop_front();
            }
            item.last_update = now;
        }
        item.total_bytes = total_bytes;
        item.active_chunks = std::max(1, active_chunks);

        if (vt_enabled_ &&
            std::chrono::duration<double>(now - last_render_).count() >= 0.08) {
            render_locked(now);
        }
    }

    // Remove an active transfer slot (e.g. before printing its final status).
    void end_transfer(uint64_t transfer_id) {
        std::lock_guard<std::mutex> lock(mutex_);
        active_.erase(transfer_id);
    }

    // Print a permanent completion line with strictly monotonic [done/total] prefix.
    void complete_task(uint64_t transfer_id,
                       const std::string& detail_suffix,
                       uint64_t downloaded_bytes_added) {
        std::lock_guard<std::mutex> lock(mutex_);
        active_.erase(transfer_id);
        ++completed_tasks_;
        completed_bytes_ += downloaded_bytes_added;

        std::ostringstream prefix;
        prefix << "[" << std::setw(3) << completed_tasks_ << "/" << total_tasks_ << "] " << detail_suffix;
        std::string line = prefix.str();

        if (vt_enabled_) {
            clear_live_locked();
            std::cout << line << "\n";
            render_locked(Clock::now());
        } else {
            std::cout << line << "\n" << std::flush;
        }
    }

    // Print a permanent log line (e.g. --verbose output) without corrupting progress bars.
    void log_line(const std::string& line) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (vt_enabled_) {
            clear_live_locked();
            std::cout << line << "\n";
            render_locked(Clock::now());
        } else {
            std::cout << line << "\n" << std::flush;
        }
    }

    // Clear the live progress panel at the end of all downloads.
    void finish() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (vt_enabled_) {
            clear_live_locked();
            std::cout << std::flush;
        }
        active_.clear();
    }

private:
    struct ActiveTransfer {
        std::string filename;
        uint64_t initial_bytes = 0;
        uint64_t downloaded_bytes = 0;
        uint64_t total_bytes = 0;
        int active_chunks = 1;
        TimePoint start_time;
        TimePoint last_update;
        std::deque<std::pair<TimePoint, uint64_t>> samples;
    };

    static void get_console_size(int& out_width, int& out_height) {
        out_width = 110;
        out_height = 30;
#ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        if (GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi)) {
            int w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
            int h = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
            if (w >= 40) out_width = w;
            if (h >= 8) out_height = h;
        }
#endif
    }

    static std::string fit_name(const std::string& name, size_t width) {
        if (name.size() <= width) {
            return name + std::string(width - name.size(), ' ');
        }
        if (width <= 3) return name.substr(0, width);
        return name.substr(0, width - 3) + "...";
    }

    static std::string clamp_line(const std::string& line, int max_cols) {
        if (max_cols <= 1) return {};
        size_t limit = static_cast<size_t>(max_cols - 1);
        if (line.size() <= limit) return line;
        return line.substr(0, limit);
    }

    static double compute_speed(const ActiveTransfer& item, TimePoint now) {
        if (!item.samples.empty()) {
            const auto& oldest = item.samples.front();
            double dt = std::chrono::duration<double>(now - oldest.first).count();
            if (dt >= 0.05) {
                uint64_t delta = (item.downloaded_bytes >= oldest.second)
                                     ? (item.downloaded_bytes - oldest.second)
                                     : 0;
                return static_cast<double>(delta) / dt;
            }
        }
        double total_dt = std::chrono::duration<double>(now - item.start_time).count();
        if (total_dt >= 0.01) {
            uint64_t session_bytes = (item.downloaded_bytes >= item.initial_bytes)
                                         ? (item.downloaded_bytes - item.initial_bytes)
                                         : 0;
            return static_cast<double>(session_bytes) / total_dt;
        }
        return 0.0;
    }

    static std::string make_bar(double ratio, size_t width, size_t anim_tick, bool known_total) {
        std::string bar(width, '-');
        if (known_total) {
            ratio = std::max(0.0, std::min(1.0, ratio));
            size_t filled = static_cast<size_t>(ratio * static_cast<double>(width) + 0.5);
            if (filled > width) filled = width;
            for (size_t i = 0; i < filled; ++i) {
                bar[i] = '#';
            }
        } else if (width >= 5) {
            size_t span = width - 4;
            size_t pos = anim_tick % (span * 2);
            if (pos >= span) pos = (span * 2) - pos;
            bar[pos] = '<';
            bar[pos + 1] = '=';
            bar[pos + 2] = '=';
            bar[pos + 3] = '>';
        }
        return bar;
    }

    void clear_live_locked() {
        if (drawn_lines_ == 0) return;
        std::string out;
        out += "\r";
        if (drawn_lines_ > 1) {
            out += "\x1b[" + std::to_string(drawn_lines_ - 1) + "A";
        }
        out += "\x1b[J";
        std::cout << out;
        drawn_lines_ = 0;
    }

    void render_locked(TimePoint now) {
        last_render_ = now;
        ++anim_tick_;

        int width = 110;
        int height = 30;
        get_console_size(width, height);
        size_t max_bars = static_cast<size_t>(std::max(4, std::min(16, height - 4)));

        std::vector<std::string> lines;
        lines.reserve(std::min(active_.size(), max_bars) + 2);

        double total_speed = 0.0;
        uint64_t in_flight_bytes = 0;
        size_t shown_bars = 0;

        for (const auto& kv : active_) {
            const auto& item = kv.second;
            double speed = compute_speed(item, now);
            total_speed += speed;
            if (item.downloaded_bytes >= item.initial_bytes) {
                in_flight_bytes += (item.downloaded_bytes - item.initial_bytes);
            }

            if (shown_bars >= max_bars) {
                continue;
            }
            ++shown_bars;

            bool known = item.total_bytes > 0;
            double ratio = known
                               ? (static_cast<double>(item.downloaded_bytes) /
                                  static_cast<double>(item.total_bytes))
                               : 0.0;
            if (ratio > 1.0) ratio = 1.0;

            std::string bar = make_bar(ratio, 20, anim_tick_, known);
            char pct_buf[16];
            if (known) {
                std::snprintf(pct_buf, sizeof(pct_buf), "%5.1f%%", ratio * 100.0);
            } else {
                std::snprintf(pct_buf, sizeof(pct_buf), " --.-%%");
            }

            std::string size_str = known
                                       ? (format_bytes(item.downloaded_bytes) + "/" + format_bytes(item.total_bytes))
                                       : format_bytes(item.downloaded_bytes);
            double file_elapsed = std::chrono::duration<double>(now - item.start_time).count();

            std::string tag = (item.active_chunks > 1)
                                  ? ("[" + std::to_string(item.active_chunks) + "x]")
                                  : "[>] ";
            if (tag.size() < 4) tag.append(4 - tag.size(), ' ');
            std::ostringstream oss;
            oss << "  " << tag << " " << fit_name(item.filename, 23)
                << " [" << bar << "] "
                << pct_buf << " "
                << std::setw(18) << std::right << size_str << " "
                << std::setw(10) << std::right << format_speed(speed) << " "
                << std::setw(7) << std::right << format_duration(file_elapsed);
            lines.push_back(clamp_line(oss.str(), width));
        }

        if (active_.size() > shown_bars) {
            lines.push_back(clamp_line(
                "  ... and " + std::to_string(active_.size() - shown_bars) + " more active transfers",
                width));
        }

        // Total summary bar
        if (completed_tasks_ < total_tasks_ || !active_.empty()) {
            double overall_ratio = (total_tasks_ > 0)
                                       ? (static_cast<double>(completed_tasks_) /
                                          static_cast<double>(total_tasks_))
                                       : 1.0;
            char pct_buf[16];
            std::snprintf(pct_buf, sizeof(pct_buf), "%.1f%%", overall_ratio * 100.0);

            double total_elapsed = std::chrono::duration<double>(now - overall_start_).count();
            std::ostringstream total_oss;
            total_oss << "Total [" << make_bar(overall_ratio, 20, anim_tick_, true) << "] "
                      << completed_tasks_ << "/" << total_tasks_ << " (" << pct_buf << ")"
                      << " | Active: " << active_.size()
                      << " | Speed: " << format_speed(total_speed)
                      << " | Down: " << format_bytes(completed_bytes_ + in_flight_bytes)
                      << " | Time: " << format_duration(total_elapsed);
            lines.push_back(clamp_line(total_oss.str(), width));
        }

        std::string out;
        if (drawn_lines_ > 0) {
            out += "\r";
            if (drawn_lines_ > 1) {
                out += "\x1b[" + std::to_string(drawn_lines_ - 1) + "A";
            }
        }
        for (size_t i = 0; i < lines.size(); ++i) {
            out += lines[i];
            out += "\x1b[K";
            if (i + 1 < lines.size()) {
                out += "\n";
            }
        }
        if (lines.size() < drawn_lines_) {
            out += "\x1b[J";
        }
        std::cout << out << std::flush;
        drawn_lines_ = lines.size();
    }

    size_t total_tasks_ = 0;
    size_t completed_tasks_ = 0;
    uint64_t completed_bytes_ = 0;
    size_t drawn_lines_ = 0;
    size_t anim_tick_ = 0;
    bool vt_enabled_ = false;
    TimePoint overall_start_;
    TimePoint last_render_;
    std::map<uint64_t, ActiveTransfer> active_;
    std::mutex mutex_;
};

} // namespace dumpsym
