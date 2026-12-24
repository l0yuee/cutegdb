# From a clean build directory run qmake6 /path/to/registers.pro, make, then
# QT_QPA_PLATFORM=offscreen ./registers
QT += widgets testlib
CONFIG += testcase c++17
TARGET = registers
INCLUDEPATH += $$PWD $$PWD/../../ui
SOURCES += registers.cpp ../../ui/registersview.cpp
HEADERS += cutegdb/src/session.cxxqt.h ../../ui/registersview.h
