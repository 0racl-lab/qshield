#!/bin/sh
# Builds and runs the native test suite. Needs g++ (C++20) and GoogleTest.
# GTEST_INC / GTEST_LIB point at GoogleTest if it isn't installed system-wide.
set -e
cd "$(dirname "$0")"
g++ -std=c++20 -O1 -w -Dprotected=public ${GTEST_INC:+-I $GTEST_INC} qshield_mock_test.cpp \
    ${GTEST_LIB:+-L $GTEST_LIB} -lgtest_main -lgtest -lpthread ${SAN} -o ${OUT:-/tmp/qshield_test}
${OUT:-/tmp/qshield_test} "$@"
