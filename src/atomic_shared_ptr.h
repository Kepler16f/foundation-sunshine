/**
 * @file src/atomic_shared_ptr.h
 * @brief Portable wrapper for std::atomic<std::shared_ptr<T>> (fallback for libc++ without C++20 atomic<shared_ptr>).
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <mutex>
#include <utility>

namespace sunshine {
#if defined(_LIBCPP_VERSION)
  template<typename T>
  class atomic_shared_ptr_t {
  public:
    using value_type = std::shared_ptr<T>;

    constexpr atomic_shared_ptr_t() noexcept = default;
    constexpr atomic_shared_ptr_t(std::nullptr_t) noexcept {}
    explicit atomic_shared_ptr_t(std::shared_ptr<T> desired) noexcept : ptr_(std::move(desired)) {}

    atomic_shared_ptr_t(const atomic_shared_ptr_t &) = delete;
    atomic_shared_ptr_t &operator=(const atomic_shared_ptr_t &) = delete;

    std::shared_ptr<T>
    load(std::memory_order = std::memory_order_seq_cst) const noexcept {
      std::lock_guard lock { mutex_ };
      return ptr_;
    }

    void
    store(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept {
      std::shared_ptr<T> old;
      {
        std::lock_guard lock { mutex_ };
        old = std::move(ptr_);
        ptr_ = std::move(desired);
      }
    }

    std::shared_ptr<T>
    exchange(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept {
      std::lock_guard lock { mutex_ };
      std::shared_ptr<T> old = std::move(ptr_);
      ptr_ = std::move(desired);
      return old;
    }

    bool
    compare_exchange_strong(
      std::shared_ptr<T> &expected,
      std::shared_ptr<T> desired,
      std::memory_order = std::memory_order_seq_cst,
      std::memory_order = std::memory_order_seq_cst) noexcept {
      std::shared_ptr<T> old;
      {
        std::lock_guard lock { mutex_ };
        if (ptr_.owner_before(expected) || expected.owner_before(ptr_)) {
          expected = ptr_;
          return false;
        }
        old = std::move(ptr_);
        ptr_ = std::move(desired);
      }
      return true;
    }

    bool
    compare_exchange_weak(
      std::shared_ptr<T> &expected,
      std::shared_ptr<T> desired,
      std::memory_order success = std::memory_order_seq_cst,
      std::memory_order failure = std::memory_order_seq_cst) noexcept {
      return compare_exchange_strong(expected, std::move(desired), success, failure);
    }

  private:
    mutable std::mutex mutex_;
    std::shared_ptr<T> ptr_;
  };
#else
  template<typename T>
  using atomic_shared_ptr_t = std::atomic<std::shared_ptr<T>>;
#endif
}  // namespace sunshine
