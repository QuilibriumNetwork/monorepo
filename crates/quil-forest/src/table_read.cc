// Reads one table file at a time, as a compaction taking it would: RocksDB's
// C API reads only all the levels of a family at once. It opens each file by
// its path and never receives a Rust DB's private pointer. Its internal
// headers are those of the RocksDB source the build links
// (`librocksdb-sys`, pinned), with the defines that build uses (build.rs).
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include "db/blob/blob_index.h"
#include "db/blob/blob_log_format.h"
#include "db/dbformat.h"
#include "db/range_tombstone_fragmenter.h"
#include "file/filename.h"
#include "file/random_access_file_reader.h"
#include "options/cf_options.h"
#include "rocksdb/env.h"
#include "rocksdb/file_system.h"
#include "rocksdb/options.h"
#include "rocksdb/table.h"
#include "rocksdb/utilities/options_util.h"
#include "table/internal_iterator.h"
#include "table/table_builder.h"
#include "table/table_reader.h"

using namespace ROCKSDB_NAMESPACE;

namespace {

constexpr int kOk = 0;
constexpr int kFailed = 1;
constexpr int kMissing = 2;

int result(const Status& status, char** error) {
  if (status.ok()) return kOk;
  *error = strdup(status.ToString().c_str());
  return status.IsPathNotFound() || status.IsNotFound() ? kMissing : kFailed;
}

Options reading() {
  Options options;
  BlockBasedTableOptions table;
  table.no_block_cache = true;
  options.table_factory.reset(NewBlockBasedTableFactory(table));
  return options;
}

ReadOptions checked(size_t readahead) {
  ReadOptions options;
  options.verify_checksums = true;
  options.fill_cache = false;
  options.total_order_seek = true;
  options.readahead_size = readahead;
  return options;
}

}  // namespace

extern "C" {

struct QuilTable {
  Options options;
  EnvOptions env_options;
  ImmutableOptions immutable;
  MutableCFOptions mutable_options;
  std::unique_ptr<TableReader> reader;

  QuilTable()
      : options(reading()),
        env_options(options),
        immutable(options),
        mutable_options(ColumnFamilyOptions(options)) {}

  // The table's entries, not merged with any other's. `read` outlives it.
  std::unique_ptr<InternalIterator> entries(const ReadOptions& read) const {
    return std::unique_ptr<InternalIterator>(
        reader->NewIterator(read, nullptr, nullptr, false,
                            TableReaderCaller::kSSTFileReader));
  }
};

typedef void (*QuilRange)(void* context, const char* start, size_t start_len,
                          const char* end, size_t end_len);

void quil_table_error_free(char* error) { free(error); }

void quil_table_close(QuilTable* table) { delete table; }

// Open the table file at `path`, as SstFileReader::Open.
int quil_table_open(const char* path, size_t path_len, QuilTable** out,
                    char** error) {
  const std::string name(path, path_len);
  auto table = std::make_unique<QuilTable>();
  const FileOptions files(table->env_options);
  const auto& fs = table->options.env->GetFileSystem();
  uint64_t size = 0;
  Status s = fs->GetFileSize(name, files.io_options, &size, nullptr);
  std::unique_ptr<FSRandomAccessFile> file;
  if (s.ok()) s = fs->NewRandomAccessFile(name, files, &file, nullptr);
  if (s.ok()) {
    TableReaderOptions options(table->immutable,
                               table->mutable_options.prefix_extractor,
                               table->env_options,
                               table->immutable.internal_comparator,
                               table->mutable_options
                                   .block_protection_bytes_per_key);
    options.largest_seqno = kMaxSequenceNumber;
    s = table->options.table_factory->NewTableReader(
        options,
        std::make_unique<RandomAccessFileReader>(std::move(file), name), size,
        &table->reader);
  }
  if (s.ok()) *out = table.release();
  return result(s, error);
}

// Check every block of the table, those under a range tombstone included.
int quil_table_verify(QuilTable* table, size_t readahead, char** error) {
  return result(table->reader->VerifyChecksum(
                    checked(readahead), TableReaderCaller::kSSTFileReader),
                error);
}

// Give `each` the table's range tombstones, `[start, end)`.
int quil_table_tombstones(QuilTable* table, QuilRange each, void* context,
                          char** error) {
  const ReadOptions read = checked(0);
  std::unique_ptr<FragmentedRangeTombstoneIterator> iter(
      table->reader->NewRangeTombstoneIterator(read));
  if (!iter) return kOk;
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    const Slice start = iter->start_key();
    const Slice end = iter->end_key();
    each(context, start.data(), start.size(), end.data(), end.size());
  }
  return result(iter->status(), error);
}

// Whether the table has an entry, a deletion included, in `[start, end]`.
int quil_table_holds(QuilTable* table, const char* start, size_t start_len,
                     const char* end, size_t end_len, bool* holds,
                     char** error) {
  const ReadOptions read = checked(0);
  auto iter = table->entries(read);
  const InternalKey from(Slice(start, start_len), kMaxSequenceNumber,
                         kValueTypeForSeek);
  iter->Seek(from.Encode());
  *holds = iter->Valid() &&
           ExtractUserKey(iter->key()).compare(Slice(end, end_len)) <= 0;
  return result(iter->status(), error);
}

// Whether the table's last entry, range tombstones aside, is of `key`.
int quil_table_ends_at(QuilTable* table, const char* key, size_t key_len,
                       bool* ends, char** error) {
  const ReadOptions read = checked(0);
  auto iter = table->entries(read);
  iter->SeekToLast();
  *ends = iter->Valid() && ExtractUserKey(iter->key()) == Slice(key, key_len);
  return result(iter->status(), error);
}

// Check every block a compaction reads of the table, those under a range
// tombstone included, and the values its entries keep in the blob files of
// the store at `dir`.
int quil_table_blobs(QuilTable* table, const char* dir, size_t dir_len,
                     size_t readahead, char** error) {
  const std::string store(dir, dir_len);
  const FileOptions files(table->env_options);
  const auto& fs = table->options.env->GetFileSystem();
  const ReadOptions read = checked(readahead);
  auto iter = table->entries(read);
  uint64_t open = 0;
  std::unique_ptr<FSRandomAccessFile> file;
  std::vector<char> buffer;
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    const Slice key = iter->key();
    if (ExtractValueType(key) != kTypeBlobIndex) continue;
    const Slice user_key = ExtractUserKey(key);
    BlobIndex index;
    Status s = index.DecodeFrom(iter->value());
    if (!s.ok()) return result(s, error);
    if (index.IsInlined()) continue;
    const std::string name = BlobFileName(store, index.file_number());
    if (!file || open != index.file_number()) {
      file.reset();
      s = fs->NewRandomAccessFile(name, files, &file, nullptr);
      if (!s.ok()) return result(s, error);
      open = index.file_number();
    }
    const uint64_t before =
        BlobLogRecord::CalculateAdjustmentForRecordHeader(user_key.size());
    const auto damaged = [&](const std::string& what) {
      return result(Status::Corruption(
                        what, "in " + name + " offset " +
                                  std::to_string(index.offset())),
                    error);
    };
    if (index.offset() < before ||
        index.size() > std::numeric_limits<uint32_t>::max()) {
      return damaged("blob index out of bounds");
    }
    const size_t length = static_cast<size_t>(before + index.size());
    buffer.resize(length);
    Slice record;
    s = file->Read(index.offset() - before, length, files.io_options, &record,
                   buffer.data(), nullptr);
    if (!s.ok()) return result(s, error);
    if (record.size() != length) return damaged("blob record truncated");
    BlobLogRecord blob;
    s = blob.DecodeHeaderFrom(Slice(record.data(), BlobLogRecord::kHeaderSize));
    if (!s.ok()) return damaged("blob record header: " + s.ToString());
    blob.key = Slice(record.data() + BlobLogRecord::kHeaderSize,
                     user_key.size());
    blob.value = Slice(record.data() + before, index.size());
    if (blob.key_size != user_key.size() || blob.value_size != index.size() ||
        blob.key != user_key) {
      return damaged("blob record of another key");
    }
    s = blob.CheckBlobCRC();
    if (!s.ok()) return damaged("blob record: " + s.ToString());
  }
  return result(iter->status(), error);
}

// `max_compaction_bytes` of `family` in the store at `dir`, as RocksDB
// recorded its options: their every change writes them anew.
int quil_max_compaction_bytes(const char* dir, size_t dir_len,
                              const char* family, size_t family_len,
                              uint64_t* bytes, char** error) {
  ConfigOptions config;
  config.ignore_unknown_options = true;
  config.ignore_unsupported_options = true;
  DBOptions db;
  std::vector<ColumnFamilyDescriptor> families;
  const Status s =
      LoadLatestOptions(config, std::string(dir, dir_len), &db, &families);
  if (!s.ok()) return result(s, error);
  const std::string name(family, family_len);
  for (const auto& described : families) {
    if (described.name != name) continue;
    const auto& options = described.options;
    // 0 stands for 25 table files, as ColumnFamilyData sanitizes it.
    *bytes = options.max_compaction_bytes != 0
                 ? options.max_compaction_bytes
                 : options.target_file_size_base * 25;
    return kOk;
  }
  return result(Status::InvalidArgument("no such column family", name), error);
}

}  // extern "C"
