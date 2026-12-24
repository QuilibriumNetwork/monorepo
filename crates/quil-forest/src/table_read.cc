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
                          const char* end, size_t end_len, uint64_t seq);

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

// Give `each` the table's range tombstones, `[start, end)`, and their
// sequence numbers.
int quil_table_tombstones(QuilTable* table, QuilRange each, void* context,
                          char** error) {
  const ReadOptions read = checked(0);
  std::unique_ptr<FragmentedRangeTombstoneIterator> iter(
      table->reader->NewRangeTombstoneIterator(read));
  if (!iter) return kOk;
  for (iter->SeekToFirst(); iter->Valid(); iter->Next()) {
    const Slice start = iter->start_key();
    const Slice end = iter->end_key();
    each(context, start.data(), start.size(), end.data(), end.size(),
         iter->seq());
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

// The entries of one table in order, newest first within a key, each block
// checked as it is read, those under a range tombstone included.
struct QuilEntries {
  ReadOptions read;
  std::unique_ptr<InternalIterator> iter;
  bool started = false;
};

// One entry; `key` lives until the next one is asked for.
struct QuilEntry {
  const char* key;
  size_t key_len;
  uint64_t seq;
  // Whether it hides every older entry of its key.
  bool hides;
  // Whether its value is in a blob file, and where.
  bool blob;
  uint64_t file;
  uint64_t offset;
  uint64_t size;
};

QuilEntries* quil_entries_open(QuilTable* table, size_t readahead) {
  auto entries = std::make_unique<QuilEntries>();
  entries->read = checked(readahead);
  entries->iter = table->entries(entries->read);
  return entries.release();
}

void quil_entries_close(QuilEntries* entries) { delete entries; }

// The next entry; `*more` is false past the last.
int quil_entries_next(QuilEntries* entries, QuilEntry* entry, bool* more,
                      char** error) {
  auto& iter = *entries->iter;
  if (entries->started) {
    iter.Next();
  } else {
    iter.SeekToFirst();
    entries->started = true;
  }
  *more = iter.Valid();
  if (!*more) return result(iter.status(), error);
  ParsedInternalKey key;
  Status s = ParseInternalKey(iter.key(), &key, false);
  if (!s.ok()) return result(s, error);
  *entry = QuilEntry{};
  entry->key = key.user_key.data();
  entry->key_len = key.user_key.size();
  entry->seq = key.sequence;
  // A merge reads the older value, and a single deletion pairs with one.
  entry->hides = key.type == kTypeValue || key.type == kTypeBlobIndex ||
                 key.type == kTypeDeletion;
  if (key.type != kTypeBlobIndex) return kOk;
  BlobIndex index;
  s = index.DecodeFrom(iter.value());
  if (!s.ok()) return result(s, error);
  if (index.IsInlined()) return kOk;
  entry->blob = true;
  entry->file = index.file_number();
  entry->offset = index.offset();
  entry->size = index.size();
  return kOk;
}

// The blob files of the store at `dir`, the last one read kept open.
struct QuilBlobs {
  std::string store;
  std::shared_ptr<FileSystem> fs = FileSystem::Default();
  FileOptions options;
  uint64_t open = 0;
  std::unique_ptr<FSRandomAccessFile> file;
  std::vector<char> buffer;
};

QuilBlobs* quil_blobs_open(const char* dir, size_t dir_len) {
  auto blobs = std::make_unique<QuilBlobs>();
  blobs->store.assign(dir, dir_len);
  return blobs.release();
}

void quil_blobs_close(QuilBlobs* blobs) { delete blobs; }

// Read and check the value of `entry`, as a compaction moving it would.
int quil_blobs_check(QuilBlobs* blobs, const QuilEntry* entry, char** error) {
  const Slice user_key(entry->key, entry->key_len);
  const std::string name = BlobFileName(blobs->store, entry->file);
  Status s;
  if (!blobs->file || blobs->open != entry->file) {
    blobs->file.reset();
    s = blobs->fs->NewRandomAccessFile(name, blobs->options, &blobs->file,
                                       nullptr);
    if (!s.ok()) return result(s, error);
    blobs->open = entry->file;
  }
  const uint64_t before =
      BlobLogRecord::CalculateAdjustmentForRecordHeader(user_key.size());
  const auto damaged = [&](const std::string& what) {
    return result(
        Status::Corruption(what, "in " + name + " offset " +
                                     std::to_string(entry->offset)),
        error);
  };
  if (entry->offset < before ||
      entry->size > std::numeric_limits<uint32_t>::max()) {
    return damaged("blob index out of bounds");
  }
  const size_t length = static_cast<size_t>(before + entry->size);
  blobs->buffer.resize(length);
  Slice record;
  s = blobs->file->Read(entry->offset - before, length,
                        blobs->options.io_options, &record,
                        blobs->buffer.data(), nullptr);
  if (!s.ok()) return result(s, error);
  if (record.size() != length) return damaged("blob record truncated");
  BlobLogRecord blob;
  s = blob.DecodeHeaderFrom(Slice(record.data(), BlobLogRecord::kHeaderSize));
  if (!s.ok()) return damaged("blob record header: " + s.ToString());
  blob.key = Slice(record.data() + BlobLogRecord::kHeaderSize, user_key.size());
  blob.value = Slice(record.data() + before, entry->size);
  if (blob.key_size != user_key.size() || blob.value_size != entry->size ||
      blob.key != user_key) {
    return damaged("blob record of another key");
  }
  s = blob.CheckBlobCRC();
  if (!s.ok()) return damaged("blob record: " + s.ToString());
  return kOk;
}

// Give `each` the number of every blob file of the store at `dir` that may
// be of the column family of `table`: a file's header names its family.
int quil_table_blob_files(QuilTable* table, const char* dir, size_t dir_len,
                          void (*each)(void* context, uint64_t number),
                          void* context, char** error) {
  const std::string store(dir, dir_len);
  const FileOptions files(table->env_options);
  const auto& fs = table->options.env->GetFileSystem();
  const uint64_t family = table->reader->GetTableProperties()->column_family_id;
  const uint64_t unknown =
      TablePropertiesCollectorFactory::Context::kUnknownColumnFamily;
  std::vector<std::string> names;
  const Status s = fs->GetChildren(store, files.io_options, &names, nullptr);
  if (!s.ok()) return result(s, error);
  for (const auto& name : names) {
    uint64_t number = 0;
    FileType type;
    if (!ParseFileName(name, &number, &type) || type != kBlobFile) continue;
    std::unique_ptr<FSRandomAccessFile> file;
    IOStatus read = fs->NewRandomAccessFile(BlobFileName(store, number), files,
                                            &file, nullptr);
    if (read.IsPathNotFound() || read.IsNotFound()) continue;
    char buffer[BlobLogHeader::kSize];
    Slice bytes;
    if (read.ok()) {
      read = file->Read(0, sizeof(buffer), files.io_options, &bytes, buffer,
                        nullptr);
    }
    BlobLogHeader header;
    // One whose family cannot be told counts.
    if (family == unknown || !read.ok() || !header.DecodeFrom(bytes).ok() ||
        header.column_family_id == family) {
      each(context, number);
    }
  }
  return kOk;
}

// What a manual compaction of a family goes by.
struct QuilFamilyOptions {
  uint64_t max_compaction_bytes;
  int levels;
  // Whether it moves the values of the oldest blob files, and the part of
  // the files that counts as old.
  bool collects;
  double age_cutoff;
};

// The options of `family` in the store at `dir`, as RocksDB recorded them:
// their every change writes them anew.
int quil_family_options(const char* dir, size_t dir_len, const char* family,
                        size_t family_len, QuilFamilyOptions* out,
                        char** error) {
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
    out->max_compaction_bytes = options.max_compaction_bytes != 0
                                    ? options.max_compaction_bytes
                                    : options.target_file_size_base * 25;
    out->levels = options.num_levels;
    out->collects = options.enable_blob_garbage_collection;
    out->age_cutoff = options.blob_garbage_collection_age_cutoff;
    return kOk;
  }
  return result(Status::InvalidArgument("no such column family", name), error);
}

}  // extern "C"
