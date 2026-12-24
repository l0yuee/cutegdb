#pragma once

#include <string>
#include <vector>

// The widget needs only the standard string and vector operations of the generated bridge.
namespace rust {
using String = std::string;
template<typename T> using Vec = std::vector<T>;
}
