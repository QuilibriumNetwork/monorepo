// CompactFiles is absent from the RocksDB 8.10 C API. This bridge opens its
// own offline DB and never receives a Rust DB's private pointer.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>
#include <sys/statvfs.h>
#include <rocksdb/db.h>
#include <rocksdb/metadata.h>
#include <rocksdb/listener.h>
#include <rocksdb/options.h>
#include <rocksdb/sst_file_reader.h>

extern "C" {
struct QuilArchiveGuard {
  const char* key;
  size_t key_len;
  const char* value;
  size_t value_len;
};
struct QuilArchiveDrainResult {
  uint64_t input_bytes;
  uint64_t input_files;
  uint64_t l0_before;
  uint64_t l0_after;
  uint64_t free_bytes;
};
struct QuilArchiveFile {
  const char* name;
  uint64_t size;
  int32_t level;
};
struct QuilArchiveCompactResult {
  uint64_t input_bytes;
  uint64_t output_bytes;
  uint64_t free_bytes;
};
struct QuilArchiveRange {
  const char* start;
  size_t start_len;
  const char* end;
  size_t end_len;
};
struct QuilArchivePrunedResult {
  uint64_t property_files;
  uint64_t initial_markers;
  uint64_t jobs;
  uint64_t input_bytes;
  uint64_t output_bytes;
  uint64_t free_bytes;
  uint64_t selected_bytes;
  uint64_t selected_markers;
  uint64_t selected_files;
  uint64_t minimum_input_bytes;
  uint64_t bottom_level_jobs;
  uint64_t pending_output_files;
  uint64_t deferred_files;
  int32_t selected_level;
  int32_t stop_reason;  // 0: limit/preview, 1: no markers, 2: input limit, 3: low yield, 4: requested descent finished
};
}

namespace {
constexpr uint64_t MIB = uint64_t{1} << 20;

void check(const rocksdb::Status& status) {
  if (!status.ok()) throw std::runtime_error(status.ToString());
}

uint64_t free_bytes(const char* path) {
  struct statvfs stat{};
  if (statvfs(path, &stat) != 0)
    throw std::runtime_error("cannot read filesystem free space");
  const auto unit = stat.f_frsize ? stat.f_frsize : stat.f_bsize;
  if (unit && stat.f_bavail > std::numeric_limits<uint64_t>::max() / unit)
    throw std::runtime_error("filesystem free-space overflow");
  return uint64_t(stat.f_bavail) * unit;
}

void require_free(const char* path, uint64_t needed) {
  const uint64_t available = free_bytes(path);
  if (available < needed)
    throw std::runtime_error("maintenance needs " + std::to_string(needed) +
                             " free bytes; available " + std::to_string(available));
}

void check_guard(rocksdb::DB* db, const QuilArchiveGuard* guards, size_t count) {
  if (!guards || !count) throw std::runtime_error("missing protected root records");
  for (size_t i = 0; i < count; ++i) {
    std::string value;
    check(db->Get(rocksdb::ReadOptions(),
                  rocksdb::Slice(guards[i].key, guards[i].key_len), &value));
    if (value != std::string(guards[i].value, guards[i].value_len))
      throw std::runtime_error("protected head/root changed since preview; refusing to continue");
  }
}

using LowerFiles = std::map<std::string, std::pair<int, uint64_t>>;
LowerFiles lower_files(const rocksdb::ColumnFamilyMetaData& meta) {
  LowerFiles files;
  for (const auto& level : meta.levels)
    if (level.level >= 2)
      for (const auto& file : level.files)
        files.emplace(file.relative_filename, std::make_pair(level.level, file.size));
  return files;
}

std::unique_ptr<rocksdb::DB> open_offline(const char* path, bool read_only = false) {
  rocksdb::Options opts;
  opts.create_if_missing = false;
  opts.paranoid_checks = true;
  opts.disable_auto_compactions = true;
  // Staging can leave more L0 files than the normal node's write-stop limit.
  // Offline jobs enforce their own input/free-space limits before compaction;
  // recovering and flushing WAL must not wait for disabled automatic work.
  opts.level0_slowdown_writes_trigger = std::numeric_limits<int>::max();
  opts.level0_stop_writes_trigger = std::numeric_limits<int>::max();
  opts.soft_pending_compaction_bytes_limit = 0;
  opts.hard_pending_compaction_bytes_limit = 0;
  opts.compression = rocksdb::kLZ4Compression;
  opts.max_open_files = 256;
  opts.skip_stats_update_on_db_open = true;
  opts.write_buffer_size = 16 * MIB;
  opts.max_write_buffer_number = 2;
  opts.max_background_jobs = 2;
  opts.max_log_file_size = MIB;
  opts.keep_log_file_num = std::numeric_limits<size_t>::max();
  std::vector<std::string> families;
  check(rocksdb::DB::ListColumnFamilies(opts, path, &families));
  if (families != std::vector<std::string>{"default"})
    throw std::runtime_error("maintenance requires only the default column family");
  rocksdb::DB* opened = nullptr;
  check(read_only ? rocksdb::DB::OpenForReadOnly(opts, path, &opened)
                  : rocksdb::DB::Open(opts, path, &opened));
  return std::unique_ptr<rocksdb::DB>(opened);
}

void drain(const char* path, const QuilArchiveGuard* guards, size_t guard_count,
           uint64_t max_input, uint64_t reserve, QuilArchiveDrainResult* result) {
  if (!max_input || !reserve || !result)
    throw std::runtime_error("invalid L0 drain limits");
  require_free(path, reserve);
  auto db = open_offline(path);
  check_guard(db.get(), guards, guard_count);
  // WAL recovery can leave memtable entries invisible to the live-file list.
  // Flush them before sizing the job; no application writes run in this process.
  rocksdb::FlushOptions flush;
  flush.wait = true;
  check(db->Flush(flush));
  rocksdb::ColumnFamilyMetaData before;
  db->GetColumnFamilyMetaData(&before);
  const auto untouched = lower_files(before);
  std::vector<std::string> names;
  for (const auto& level : before.levels) {
    if (level.level > 1) continue;
    if (level.level == 0) result->l0_before = level.files.size();
    for (const auto& file : level.files) {
      if (result->input_bytes > std::numeric_limits<uint64_t>::max() - file.size)
        throw std::runtime_error("L0 drain input-size overflow");
      result->input_bytes += file.size;
      names.push_back(file.relative_filename);
    }
  }
  result->input_files = names.size();
  if (result->l0_before == 0) {
    result->input_bytes = 0;
    result->input_files = 0;
    result->free_bytes = free_bytes(path);
    return;
  }
  if (result->input_bytes > max_input)
    throw std::runtime_error("L0 plus L1 input is " + std::to_string(result->input_bytes) +
                             " bytes; exceeds --max-input-mib limit (no compaction started)");
  if (result->input_bytes > (std::numeric_limits<uint64_t>::max() - reserve) / 2)
    throw std::runtime_error("L0 drain space budget overflow");
  require_free(path, reserve + 2 * result->input_bytes);
  rocksdb::CompactionOptions compact;
  compact.compression = rocksdb::kLZ4Compression;
  compact.output_file_size_limit = 16 * MIB;
  compact.max_subcompactions = 1;
  // ALL L0/L1 files are already included. CompactFiles sanitizes inputs only
  // through its output level (1), so it cannot add unbudgeted L2-L6 files.
  // Automatic compaction stays disabled: there is no cascade after this job.
  check(db->CompactFiles(compact, names, 1));
  rocksdb::ColumnFamilyMetaData after;
  db->GetColumnFamilyMetaData(&after);
  for (const auto& level : after.levels)
    if (level.level == 0) result->l0_after = level.files.size();
  if (result->l0_after != 0)
    throw std::runtime_error("L0 files remain after the bounded drain");
  if (lower_files(after) != untouched)
    throw std::runtime_error("L2-L6 file membership changed during L0 drain");
  check_guard(db.get(), guards, guard_count);
  result->free_bytes = free_bytes(path);
}

std::string basename(const std::string& path) {
  const auto slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

using FileNames = std::set<std::string>;

// Include adjacent SSTs sharing a boundary user key, as CompactFiles does.
void clean_cut(const std::vector<rocksdb::SstFileMetaData>& files,
               size_t& first, size_t& end) {
  while (first && files[first - 1].largestkey >= files[first].smallestkey) --first;
  while (end < files.size() && files[end].smallestkey <= files[end - 1].largestkey) ++end;
}

// Validate the complete two-level input before CompactFiles can expand it.
// Target-level expansion does not pull more files from the source level.
FileNames required_inputs(const rocksdb::ColumnFamilyMetaData& meta,
                          const FileNames& chosen, int output_level) {
  const auto& source = meta.levels[output_level - 1].files;
  size_t first = source.size(), end = 0;
  for (size_t i = 0; i < source.size(); ++i) {
    if (chosen.count(source[i].relative_filename)) {
      first = std::min(first, i);
      end = i + 1;
    }
  }
  if (!end) throw std::runtime_error("compaction plan has no source-level input");
  clean_cut(source, first, end);
  FileNames required;
  for (size_t i = first; i < end; ++i) required.insert(source[i].relative_filename);
  const auto& target = meta.levels[output_level].files;
  size_t lo = target.size(), hi = 0;
  for (size_t i = 0; i < target.size(); ++i) {
    if (target[i].smallestkey <= source[end - 1].largestkey &&
        target[i].largestkey >= source[first].smallestkey) {
      lo = std::min(lo, i);
      hi = i + 1;
    }
  }
  if (hi) {
    clean_cut(target, lo, hi);
    for (size_t i = lo; i < hi; ++i) required.insert(target[i].relative_filename);
  }
  return required;
}

void compact_open(rocksdb::DB* db, const char* path,
                  const QuilArchiveGuard* guards, size_t guard_count,
                  const QuilArchiveFile* planned, size_t count, int output_level,
                  uint64_t max_input, uint64_t reserve, QuilArchiveCompactResult* result,
                  std::vector<rocksdb::SstFileMetaData>* outputs = nullptr) {
  if (!count || !planned || !result || !max_input || !reserve ||
      output_level < 1 || output_level > 6)
    throw std::runtime_error("invalid two-level compaction plan");
  require_free(path, reserve);
  check_guard(db, guards, guard_count);
  rocksdb::ColumnFamilyMetaData before;
  db->GetColumnFamilyMetaData(&before);
  if (before.levels.size() != 7)
    throw std::runtime_error("expected seven compaction levels");
  std::map<std::string, std::pair<int, uint64_t>> all;
  for (const auto& level : before.levels)
    for (const auto& file : level.files)
      all.emplace(file.relative_filename, std::make_pair(level.level, file.size));
  FileNames names;
  for (size_t i = 0; i < count; ++i) {
    const std::string name = basename(planned[i].name);
    const auto found = all.find(name);
    if (!names.insert(name).second || found == all.end() ||
        found->second != std::make_pair(int(planned[i].level), planned[i].size) ||
        (planned[i].level != output_level - 1 && planned[i].level != output_level))
      throw std::runtime_error("compaction input changed or has an unexpected level; preview again");
    if (result->input_bytes > std::numeric_limits<uint64_t>::max() - planned[i].size)
      throw std::runtime_error("compaction input-size overflow");
    result->input_bytes += planned[i].size;
  }
  FileNames required;
  if (output_level == 1) {
    for (int level = 0; level <= 1; ++level)
      for (const auto& file : before.levels[level].files)
        required.insert(file.relative_filename);
    if (before.levels[0].files.empty())
      throw std::runtime_error("L0 drain plan has no L0 input");
  } else {
    required = required_inputs(before, names, output_level);
  }
  if (required != names)
    throw std::runtime_error("compaction plan omits required overlap or includes unrelated files; no compaction started");
  if (result->input_bytes > max_input)
    throw std::runtime_error("compaction input exceeds --max-input-mib; no compaction started");
  if (result->input_bytes > (std::numeric_limits<uint64_t>::max() - reserve) / 2)
    throw std::runtime_error("compaction space budget overflow");
  require_free(path, reserve + 2 * result->input_bytes);
  rocksdb::CompactionOptions opts;
  opts.compression = rocksdb::kLZ4Compression;
  opts.output_file_size_limit = 16 * MIB;
  opts.max_subcompactions = 1;
  rocksdb::CompactionJobInfo info;
  check(db->CompactFiles(opts, std::vector<std::string>(names.begin(), names.end()),
                        output_level, -1, nullptr, &info));
  FileNames actual;
  for (const auto& file : info.input_files) actual.insert(basename(file));
  if (actual != names)
    throw std::runtime_error("RocksDB used unexpected compaction inputs; stopping");
  rocksdb::ColumnFamilyMetaData after;
  db->GetColumnFamilyMetaData(&after);
  for (const auto& level : after.levels) {
    for (const auto& file : level.files) {
      if (names.count(file.relative_filename))
        throw std::runtime_error("planned input SST remains after compaction");
      const auto found = all.find(file.relative_filename);
      if (found == all.end()) {
        if (level.level != output_level)
          throw std::runtime_error("unexpected compaction output level");
        result->output_bytes += file.size;
        if (outputs) outputs->push_back(file);
      } else {
        if (found->second != std::make_pair(level.level, file.size))
          throw std::runtime_error("an unselected SST changed during compaction");
        all.erase(found);
      }
    }
  }
  for (const auto& name : names) all.erase(name);
  if (!all.empty()) throw std::runtime_error("an unselected SST disappeared during compaction");
  check_guard(db, guards, guard_count);
  result->free_bytes = free_bytes(path);
}

void compact_files(const char* path, const QuilArchiveGuard* guards, size_t guard_count,
                   const QuilArchiveFile* planned, size_t count, int output_level,
                   uint64_t max_input, uint64_t reserve, QuilArchiveCompactResult* result) {
  require_free(path, reserve);
  auto db = open_offline(path);
  check_guard(db.get(), guards, guard_count);
  rocksdb::FlushOptions flush;
  flush.wait = true;
  check(db->Flush(flush));
  rocksdb::ColumnFamilyMetaData meta;
  db->GetColumnFamilyMetaData(&meta);
  if (output_level < 2 || !meta.levels[0].files.empty())
    throw std::runtime_error("expected empty L0; preview drain-l0 before compaction");
  compact_open(db.get(), path, guards, guard_count, planned, count, output_level,
               max_input, reserve, result);
}

uint64_t checked_add(uint64_t a, uint64_t b) {
  if (a > std::numeric_limits<uint64_t>::max() - b)
    throw std::runtime_error("maintenance counter overflow");
  return a + b;
}

struct Markers {
  uint64_t total;
  uint64_t ranges;
  uint64_t entries;
  uint64_t raw_value_bytes;
};
using MarkerCache = std::unordered_map<std::string, Markers>;
using Ranges = std::vector<std::pair<std::string, std::string>>;

bool relevant(const rocksdb::SstFileMetaData& file, const Ranges& ranges) {
  const auto found = std::upper_bound(ranges.begin(), ranges.end(), file.smallestkey,
      [](const std::string& key, const auto& range) { return key < range.second; });
  return found != ranges.end() && file.largestkey >= found->first;
}

Markers markers(const rocksdb::SstFileMetaData& file, MarkerCache& cache,
                QuilArchivePrunedResult* result) {
  const auto cached = cache.find(file.relative_filename);
  if (cached != cache.end()) return cached->second;
  // MANIFEST metadata can have zero/uninitialized counters when opening with
  // skip_stats_update_on_db_open. Read the actual immutable SST properties.
  rocksdb::SstFileReader reader{rocksdb::Options()};
  check(reader.Open(file.directory + "/" + file.relative_filename));
  const auto props = reader.GetTableProperties();
  if (!props) throw std::runtime_error("SST table properties unavailable");
  if (props->num_range_deletions > props->num_deletions)
    throw std::runtime_error("SST deletion counters are inconsistent");
  const Markers value{props->num_deletions, props->num_range_deletions,
                      props->num_entries, props->raw_value_size};
  cache.emplace(file.relative_filename, value);
  ++result->property_files;
  if (result->property_files % 1000 == 0) {
    std::printf("read table properties for %llu SSTs\n",
                static_cast<unsigned long long>(result->property_files));
    std::fflush(stdout);
  }
  return value;
}

void census(const rocksdb::ColumnFamilyMetaData& meta, const Ranges& ranges,
            MarkerCache& cache, QuilArchivePrunedResult* result) {
  for (int level = 0; level < 6; ++level) {
    uint64_t files = 0, bytes = 0, deletes = 0, range_deletes = 0;
    for (const auto& file : meta.levels[level].files) {
      if (!relevant(file, ranges)) continue;
      const auto counts = markers(file, cache, result);
      ++files;
      bytes = checked_add(bytes, file.size);
      deletes = checked_add(deletes, counts.total);
      range_deletes = checked_add(range_deletes, counts.ranges);
    }
    result->initial_markers = checked_add(result->initial_markers, deletes);
    std::printf("GLOBAL-overlapping L%d: files=%llu bytes=%llu deletion_markers=%llu range_markers=%llu\n",
                level, static_cast<unsigned long long>(files),
                static_cast<unsigned long long>(bytes), static_cast<unsigned long long>(deletes),
                static_cast<unsigned long long>(range_deletes));
    std::fflush(stdout);
  }
  std::printf("marker counts include ranges and mixed-keyspace records; they are not logical backlog counts or reclaimable-byte estimates\n");
  std::fflush(stdout);
}

struct MarkerJob {
  std::vector<QuilArchiveFile> files;  // names borrow the current metadata
  std::string source_name;
  uint64_t bytes = 0;
  uint64_t source_markers = 0;
  int output_level = 0;
};

std::string input_kind(const rocksdb::SstFileMetaData& file) {
  const auto& key = file.smallestkey;
  const auto same_prefix = [&](size_t length) {
    return key.size() >= length && file.largestkey.size() >= length &&
           key.compare(0, length, file.largestkey, 0, length) == 0;
  };
  const std::string global(32, char(0xff));
  if (same_prefix(37) && key[0] == char(0xf7) && key[1] == 3 && key[2] == 33 &&
      static_cast<unsigned char>(key[3]) < 4 && key.compare(4, 32, global) == 0) {
    std::string kind;
    switch (key[36]) {
      case 'n': kind = "nodes"; break;
      case 'v': kind = "leaf-values"; break;
      case 's': kind = "stale-node-index"; break;
      case 'z': kind = "size-index"; break;
      case 'p': kind = "key-preimages"; break;
      default: kind = "other-records"; break;
    }
    return "GLOBAL forest/" + kind + " phase=" + std::to_string(static_cast<unsigned char>(key[3]));
  }
  if (same_prefix(38) && key[0] == 0x31 && key.compare(3, 3, std::string(3, '\0')) == 0 &&
      key.compare(6, 32, global) == 0)
    return "GLOBAL versioned-blobs set=" + std::to_string(static_cast<unsigned char>(key[1])) +
           " phase=" + std::to_string(static_cast<unsigned char>(key[2]));
  if (same_prefix(35) && key[0] == 0x35 && key.compare(3, 32, global) == 0)
    return "GLOBAL root-version-index set=" + std::to_string(static_cast<unsigned char>(key[1])) +
           " phase=" + std::to_string(static_cast<unsigned char>(key[2]));
  return "mixed-or-unclassified";
}

std::string key_prefix_hex(const std::string& key) {
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (size_t i = 0; i < std::min<size_t>(key.size(), 40); ++i) {
    const auto byte = static_cast<unsigned char>(key[i]);
    out.push_back(hex[byte >> 4]);
    out.push_back(hex[byte & 15]);
  }
  if (key.size() > 40) out += "...";
  return out;
}

void describe_inputs(const rocksdb::ColumnFamilyMetaData& meta, const MarkerJob& job,
                     MarkerCache& cache, QuilArchivePrunedResult* result) {
  struct Totals {
    uint64_t files = 0, bytes = 0, entries = 0, deletes = 0, raw_values = 0;
  };
  std::map<std::pair<int, std::string>, Totals> totals;
  FileNames chosen;
  for (const auto& file : job.files) chosen.insert(file.name);
  std::printf("selected input properties: physical entries include retained versions; raw value bytes are uncompressed, not reclaimable-byte estimates\n");
  for (int level = job.output_level - 1; level <= job.output_level; ++level) {
    for (const auto& file : meta.levels[level].files) {
      if (!chosen.count(file.relative_filename)) continue;
      const auto kind = input_kind(file);
      const auto props = markers(file, cache, result);
      auto& total = totals[{level, kind}];
      ++total.files;
      total.bytes = checked_add(total.bytes, file.size);
      total.entries = checked_add(total.entries, props.entries);
      total.deletes = checked_add(total.deletes, props.total);
      total.raw_values = checked_add(total.raw_values, props.raw_value_bytes);
      if (level == job.output_level - 1 && kind == "mixed-or-unclassified")
        std::printf("source %s key prefixes: %s .. %s\n", file.relative_filename.c_str(),
                    key_prefix_hex(file.smallestkey).c_str(), key_prefix_hex(file.largestkey).c_str());
    }
  }
  for (const auto& entry : totals) {
    const auto& total = entry.second;
    std::printf("L%d %s: files=%llu sst_bytes=%llu entries=%llu deletion_markers=%llu raw_value_bytes=%llu\n",
        entry.first.first, entry.first.second.c_str(), static_cast<unsigned long long>(total.files),
        static_cast<unsigned long long>(total.bytes), static_cast<unsigned long long>(total.entries),
        static_cast<unsigned long long>(total.deletes), static_cast<unsigned long long>(total.raw_values));
  }
  std::fflush(stdout);
}

void append_input(MarkerJob& job, const rocksdb::SstFileMetaData& file, int level) {
  job.files.push_back({file.relative_filename.c_str(), file.size, level});
  job.bytes = checked_add(job.bytes, file.size);
}

MarkerJob choose_marked(const rocksdb::ColumnFamilyMetaData& meta, const Ranges& ranges,
                        MarkerCache& cache, uint64_t limit, QuilArchivePrunedResult* result,
                        const FileNames* follow, std::string& blocked_source,
                        const FileNames* excluded = nullptr) {
  // Compare deletion density across ALL levels, including the full overlap
  // cost. A sparse deep file must not outrank a dense upper file merely by
  // being closer to L6. Prefer depth only when densities are equal.
  MarkerJob best;
  uint64_t smallest = std::numeric_limits<uint64_t>::max();
  int smallest_level = 0;
  const auto consider = [&](MarkerJob job) {
    if (job.bytes < smallest) {
      smallest = job.bytes;
      smallest_level = job.output_level - 1;
      blocked_source = job.source_name;
    }
    if (job.bytes > limit) return;
    const auto candidate = static_cast<unsigned __int128>(job.source_markers) *
                           std::max<uint64_t>(1, best.bytes);
    const auto incumbent = static_cast<unsigned __int128>(best.source_markers) *
                           std::max<uint64_t>(1, job.bytes);
    // Once work starts, finish its marked output files before selecting a
    // fresh source. Prefer the deepest output branch to reach old records
    // even when the next overlap makes its density worse than cheap moves.
    const bool same_priority = !follow || job.output_level == best.output_level;
    if (best.files.empty() || (follow && job.output_level > best.output_level) ||
        (same_priority && (candidate > incumbent ||
         (candidate == incumbent && job.output_level > best.output_level))))
      best = std::move(job);
  };
  for (int level = 5; level >= 1; --level) {
    const auto& source = meta.levels[level].files;
    const auto& target = meta.levels[level + 1].files;
    for (size_t cursor = 0; cursor < source.size();) {
      size_t first = cursor, end = cursor + 1;
      clean_cut(source, first, end);
      cursor = end;
      if (excluded && std::any_of(source.begin() + first, source.begin() + end,
          [&](const rocksdb::SstFileMetaData& file) { return excluded->count(file.relative_filename); }))
        continue;
      if (follow && std::none_of(source.begin() + first, source.begin() + end,
          [&](const rocksdb::SstFileMetaData& file) { return follow->count(file.relative_filename); }))
        continue;
      bool intersects = false;
      for (size_t i = first; i < end; ++i) intersects |= relevant(source[i], ranges);
      if (!intersects) continue;
      uint64_t count = 0;
      for (size_t i = first; i < end; ++i)
        count = checked_add(count, markers(source[i], cache, result).total);
      if (!count) continue;
      MarkerJob job;
      job.source_name = source[first].relative_filename;
      job.output_level = level + 1;
      job.source_markers = count;
      for (size_t i = first; i < end; ++i) append_input(job, source[i], level);
      const auto lower = std::lower_bound(target.begin(), target.end(), source[first].smallestkey,
          [](const rocksdb::SstFileMetaData& file, const std::string& key) { return file.largestkey < key; });
      const auto upper = std::upper_bound(target.begin(), target.end(), source[end - 1].largestkey,
          [](const std::string& key, const rocksdb::SstFileMetaData& file) { return key < file.smallestkey; });
      if (lower < upper) {
        size_t lo = static_cast<size_t>(lower - target.begin());
        size_t hi = static_cast<size_t>(upper - target.begin());
        clean_cut(target, lo, hi);
        for (size_t i = lo; i < hi; ++i) append_input(job, target[i], level + 1);
      }
      consider(std::move(job));
    }
  }
  uint64_t count = 0;
  std::string l0_source;
  const bool followed_l0 = (!follow || std::any_of(meta.levels[0].files.begin(), meta.levels[0].files.end(),
      [&](const rocksdb::SstFileMetaData& file) { return follow->count(file.relative_filename); })) &&
      (!excluded || std::none_of(meta.levels[0].files.begin(), meta.levels[0].files.end(),
      [&](const rocksdb::SstFileMetaData& file) { return excluded->count(file.relative_filename); }));
  if (followed_l0) for (const auto& file : meta.levels[0].files)
    if (relevant(file, ranges)) {
      const auto value = markers(file, cache, result).total;
      count = checked_add(count, value);
      if (value && l0_source.empty()) l0_source = file.relative_filename;
    }
  if (count && followed_l0) {
    MarkerJob job;
    job.source_name = l0_source;
    job.source_markers = count;
    job.output_level = 1;
    // Selecting all L0/L1 inputs bounds L0's special expansion.
    for (int level = 0; level <= 1; ++level)
      for (const auto& file : meta.levels[level].files) append_input(job, file, level);
    consider(std::move(job));
  }
  if (best.files.empty() && smallest != std::numeric_limits<uint64_t>::max()) {
    result->minimum_input_bytes = smallest;
    result->selected_level = smallest_level;
  }
  return best;
}

void compact_pruned(const char* path, const QuilArchiveGuard* guards, size_t guard_count,
                    const QuilArchiveRange* raw_ranges, size_t range_count,
                    const char* source_sst,
                    uint64_t limit, uint64_t reserve, uint64_t steps, bool apply, bool full_run,
                    QuilArchivePrunedResult* result) {
  if (!result || !raw_ranges || !range_count || !limit || !reserve || !steps)
    throw std::runtime_error("invalid deletion-compaction options");
  Ranges ranges;
  for (size_t i = 0; i < range_count; ++i) {
    ranges.emplace_back(std::string(raw_ranges[i].start, raw_ranges[i].start_len),
                        std::string(raw_ranges[i].end, raw_ranges[i].end_len));
    if (ranges.back().first >= ranges.back().second)
      throw std::runtime_error("invalid GLOBAL key range");
  }
  std::sort(ranges.begin(), ranges.end());
  Ranges merged;
  for (const auto& range : ranges) {
    if (!merged.empty() && range.first <= merged.back().second)
      merged.back().second = std::max(merged.back().second, range.second);
    else merged.push_back(range);
  }
  ranges = std::move(merged);
  if (apply) require_free(path, reserve);
  auto db = open_offline(path, !apply);
  check_guard(db.get(), guards, guard_count);
  if (apply) {
    rocksdb::FlushOptions flush;
    flush.wait = true;
    check(db->Flush(flush));
  }
  rocksdb::ColumnFamilyMetaData meta;
  db->GetColumnFamilyMetaData(&meta);
  if (meta.levels.size() != 7) throw std::runtime_error("expected seven compaction levels");
  MarkerCache cache;
  FileNames follow;
  FileNames deferred;
  struct YieldHistory { unsigned low_jobs = 0; uint64_t markers = 0, bytes = 1; };
  std::map<std::string, YieldHistory> yields;
  if (source_sst) {
    const std::string name(source_sst);
    bool found = false;
    for (int level = 0; level < 6; ++level)
      for (const auto& file : meta.levels[level].files)
        found |= file.relative_filename == name;
    if (!found) throw std::runtime_error("requested source SST is no longer live in L0-L5; preview again");
    follow.insert(name);
    std::printf("following source SST %s; full GLOBAL census skipped\n", source_sst);
  } else {
    census(meta, ranges, cache, result);
  }
  if (!apply) {
    std::printf("read-only census excludes pending WAL entries; apply flushes and checks the plan again\n");
    std::fflush(stdout);
  }
  unsigned low_yield_bottom_jobs = 0;
  uint64_t descent = source_sst ? 1 : 0;
  for (uint64_t step = 1; step <= steps; ++step) {
    result->minimum_input_bytes = 0;
    std::string blocked_source;
    const bool continuing = !follow.empty();
    if (source_sst && !continuing) {
      result->stop_reason = 4;
      std::printf("requested descent complete; other GLOBAL files were not inspected\n");
      std::fflush(stdout);
      break;
    }
    auto job = choose_marked(meta, ranges, cache, limit, result,
                             continuing ? &follow : nullptr, blocked_source,
                             full_run ? &deferred : nullptr);
    if (!continuing) ++descent;
    if (continuing && job.files.empty() && !result->minimum_input_bytes) {
      follow.clear();
      if (source_sst) {
        result->stop_reason = 4;
        std::printf("requested source has no remaining eligible deletion markers; other GLOBAL files were not inspected\n");
        std::fflush(stdout);
        break;
      }
      ++descent;
      job = choose_marked(meta, ranges, cache, limit, result, nullptr, blocked_source,
                          full_run ? &deferred : nullptr);
    }
    if (full_run && continuing && job.files.empty() && result->minimum_input_bytes) {
      std::printf("full run: deferring %llu pending source files whose overlaps exceed the input limit; checking other sources\n",
          static_cast<unsigned long long>(follow.size()));
      deferred.insert(follow.begin(), follow.end());
      follow.clear();
      --step; // Selecting/defering work does not consume a compaction step.
      continue;
    }
    if (job.files.empty()) {
      if (result->minimum_input_bytes) {
        result->stop_reason = 2;
        const auto bytes = result->minimum_input_bytes;
        if (bytes > (std::numeric_limits<uint64_t>::max() - reserve) / 2)
          throw std::runtime_error("compaction space budget overflow");
        std::printf("deletion compaction blocked at L%d: smallest input=%llu bytes; minimum --max-input-mib=%llu; required free bytes=%llu\n",
            result->selected_level, static_cast<unsigned long long>(bytes),
            static_cast<unsigned long long>(bytes / MIB + (bytes % MIB != 0)),
            static_cast<unsigned long long>(reserve + 2 * bytes));
        std::printf("resume this source with --source-sst %s and a sufficient --max-input-mib limit; no further compaction was run\n", blocked_source.c_str());
      } else {
        result->stop_reason = 1;
        if (full_run)
          std::printf("no further selected-family compaction fits this pass; checking deferred files\n");
        else
          std::printf("no deletion markers remain in GLOBAL-overlapping L0-L5 files; this does not establish that retention pruning is complete\n");
      }
      std::fflush(stdout);
      break;
    }
    result->selected_bytes = job.bytes;
    result->selected_markers = job.source_markers;
    result->selected_files = job.files.size();
    result->selected_level = job.output_level - 1;
    std::string kind;
    for (const auto& file : meta.levels[job.output_level - 1].files)
      if (file.relative_filename == job.source_name) { kind = input_kind(file); break; }
    auto& history = yields[kind];
    // A low-yield branch must not stop unrelated dense siblings. In full-run
    // mode only defer candidates no denser than two measured low-yield jobs
    // of this same record family. Deferral never deletes any logical record.
    if (full_run && history.low_jobs >= 2 &&
        static_cast<unsigned __int128>(job.source_markers) * history.bytes <=
        static_cast<unsigned __int128>(history.markers) * job.bytes) {
      std::printf("full run: deferring sparse %s source %s after two low-yield L6 jobs of this family\n",
                  kind.c_str(), job.source_name.c_str());
      for (const auto& file : job.files) if (file.level == job.output_level - 1) {
        deferred.insert(file.name);
        follow.erase(file.name);
      }
      --step;
      continue;
    }
    if (job.bytes > (std::numeric_limits<uint64_t>::max() - reserve) / 2)
      throw std::runtime_error("compaction space budget overflow");
    std::printf("deletion job %llu: L%d -> L%d; files=%llu input_bytes=%llu source_markers=%llu required_free=%llu descent=%llu source_sst=%s\n",
        static_cast<unsigned long long>(step), job.output_level - 1, job.output_level,
        static_cast<unsigned long long>(job.files.size()), static_cast<unsigned long long>(job.bytes),
        static_cast<unsigned long long>(job.source_markers),
        static_cast<unsigned long long>(reserve + 2 * job.bytes),
        static_cast<unsigned long long>(descent), job.source_name.c_str());
    std::fflush(stdout);
    if (!apply) {
      describe_inputs(meta, job, cache, result);
      std::printf("read-only preview; SST properties read, no data scan or compaction; pending WAL entries are not included\n");
      std::fflush(stdout);
      break;
    }
    QuilArchiveCompactResult completed{};
    std::vector<rocksdb::SstFileMetaData> outputs;
    compact_open(db.get(), path, guards, guard_count, job.files.data(), job.files.size(),
                 job.output_level, limit, reserve, &completed, &outputs);
    ++result->jobs;
    result->input_bytes = checked_add(result->input_bytes, completed.input_bytes);
    result->output_bytes = checked_add(result->output_bytes, completed.output_bytes);
    const auto gain = completed.input_bytes > completed.output_bytes
        ? completed.input_bytes - completed.output_bytes : 0;
    std::printf("deletion job %llu complete: input_bytes=%llu output_bytes=%llu free_bytes=%llu; current roots and all unselected SSTs unchanged\n",
        static_cast<unsigned long long>(step), static_cast<unsigned long long>(completed.input_bytes),
        static_cast<unsigned long long>(completed.output_bytes), static_cast<unsigned long long>(completed.free_bytes));
    std::fflush(stdout);
    for (const auto& file : job.files) {
      cache.erase(basename(file.name));
      follow.erase(basename(file.name));
      deferred.erase(basename(file.name));
    }
    if (job.output_level < 6) {
      for (const auto& file : outputs)
        if (relevant(file, ranges) && markers(file, cache, result).total)
          follow.insert(file.relative_filename);
    }
    if (job.output_level == 6) {
      ++result->bottom_level_jobs;
      const uint64_t one_percent = completed.input_bytes / 100 + (completed.input_bytes % 100 != 0);
      low_yield_bottom_jobs = gain < one_percent ? low_yield_bottom_jobs + 1 : 0;
      if (gain < one_percent) {
        if (!history.low_jobs ||
            static_cast<unsigned __int128>(job.source_markers) * history.bytes >
            static_cast<unsigned __int128>(history.markers) * completed.input_bytes) {
          history.markers = job.source_markers;
          history.bytes = completed.input_bytes;
        }
        ++history.low_jobs;
      } else {
        history = {};
      }
      if (!full_run && low_yield_bottom_jobs >= 2) {
        result->stop_reason = 3;
        std::printf("stopped after two L6 jobs each reclaimed less than 1%% of input SST bytes; further retention pruning or measurement is needed before a longer run\n");
        std::fflush(stdout);
        break;
      }
    }
    // The input names above borrow meta; release the job before replacing it.
    job.files.clear();
    db->GetColumnFamilyMetaData(&meta);
  }
  result->pending_output_files = follow.size();
  if (full_run) {
    db->GetColumnFamilyMetaData(&meta);
    uint64_t pending_markers = 0;
    for (int level = 0; level < 6; ++level) for (const auto& file : meta.levels[level].files)
      if (relevant(file, ranges)) {
        const auto count = markers(file, cache, result).total;
        if (!count) continue;
        ++result->deferred_files;
        pending_markers = checked_add(pending_markers, count);
        if (result->deferred_files <= 8)
          std::printf("full run deferred: L%d %s bytes=%llu markers=%llu\n", level, file.relative_filename.c_str(),
              static_cast<unsigned long long>(file.size), static_cast<unsigned long long>(count));
      }
    result->pending_output_files = result->deferred_files;
    result->stop_reason = result->deferred_files ? 5 : 1;
    std::printf("bounded compaction pass finished: deferred_files=%llu physical_markers=%llu; deferred work was not forced\n",
        static_cast<unsigned long long>(result->deferred_files), static_cast<unsigned long long>(pending_markers));
  }
  if (apply && source_sst && follow.empty() && result->stop_reason == 0)
    result->stop_reason = 4;
  if (apply && !full_run && !follow.empty()) {
    std::printf("descent has %llu marked output SSTs pending; resume one with --source-sst %s (a new command otherwise selects a fresh source)\n",
        static_cast<unsigned long long>(follow.size()), follow.begin()->c_str());
    std::fflush(stdout);
  }
  check_guard(db.get(), guards, guard_count);
  db.reset();
  result->free_bytes = free_bytes(path);
}
}  // namespace

extern "C" int quil_archive_drain_l0(
    const char* path, const QuilArchiveGuard* guards, size_t guard_count,
    uint64_t max_input, uint64_t reserve, QuilArchiveDrainResult* result,
    char* error, size_t error_len) noexcept {
  try {
    if (result) *result = {};
    drain(path, guards, guard_count, max_input, reserve, result);
    return 0;
  } catch (const std::exception& e) {
    if (error && error_len) std::snprintf(error, error_len, "%s", e.what());
  } catch (...) {
    if (error && error_len) std::snprintf(error, error_len, "unknown native compaction error");
  }
  return 1;
}

extern "C" int quil_archive_compact_files(
    const char* path, const QuilArchiveGuard* guards, size_t guard_count,
    const QuilArchiveFile* planned, size_t count, int32_t output_level,
    uint64_t max_input, uint64_t reserve, QuilArchiveCompactResult* result,
    char* error, size_t error_len) noexcept {
  try {
    if (result) *result = {};
    compact_files(path, guards, guard_count, planned, count, output_level,
                  max_input, reserve, result);
    return 0;
  } catch (const std::exception& e) {
    if (error && error_len) std::snprintf(error, error_len, "%s", e.what());
  } catch (...) {
    if (error && error_len) std::snprintf(error, error_len, "unknown native compaction error");
  }
  return 1;
}

extern "C" int quil_archive_compact_pruned(
    const char* path, const QuilArchiveGuard* guards, size_t guard_count,
    const QuilArchiveRange* ranges, size_t range_count, const char* source_sst, uint64_t limit,
    uint64_t reserve, uint64_t steps, int32_t apply, int32_t full_run,
    QuilArchivePrunedResult* result, char* error, size_t error_len) noexcept {
  try {
    if (result) *result = {};
    compact_pruned(path, guards, guard_count, ranges, range_count, source_sst, limit, reserve,
                   steps, apply != 0, full_run != 0, result);
    return 0;
  } catch (const std::exception& e) {
    if (error && error_len) std::snprintf(error, error_len, "%s", e.what());
  } catch (...) {
    if (error && error_len) std::snprintf(error, error_len, "unknown native compaction error");
  }
  return 1;
}
