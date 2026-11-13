// Source of random bytes for challenges and nonces.
#ifndef TASK2_RANDOM_INTERFACE_H
#define TASK2_RANDOM_INTERFACE_H

#include <stddef.h>
#include <stdint.h>

namespace task2 {

class RandomSource {
public:
    virtual ~RandomSource() {}
    virtual void fill(uint8_t* buf, size_t len) = 0;
};

}  // namespace task2

#endif
