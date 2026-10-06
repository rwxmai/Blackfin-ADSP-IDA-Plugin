// IDA 9.x adapter. GPL-2.0-or-later; see ../LICENSE.
#pragma once
#include <cstdint>
#include <idaidp.hpp>
#include <frame.hpp>

constexpr int PLFM_BLACKFIN = 0x42235;
enum blackfin_instructions { i_null, i_stop, i_call, i_jump, i_condjump, i_other, i_last };

inline int64_t bfin_sign_extend(uint64_t value, unsigned bits)
{
  if (bits == 0) return int64_t(value);
  const uint64_t sign = uint64_t(1) << (bits - 1);
  value &= (uint64_t(1) << bits) - 1;
  return int64_t(value ^ sign) - int64_t(sign);
}
