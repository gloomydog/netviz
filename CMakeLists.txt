cmake_minimum_required(VERSION 3.16)
project(netviz LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

include(GNUInstallDirs)

# Qt6: Widgets (UI) / Network (public IP, QNetworkInterface) / DBus
#      (systemd-resolved, systemd) / Concurrent (ad-block probe off the UI thread)
find_package(Qt6 REQUIRED COMPONENTS Core Widgets Network DBus Concurrent)

# NetworkManagerQt (Qt wrapper around libnm, KDE Frameworks 6)
# Arch: pacman -S networkmanager-qt
find_package(KF6NetworkManagerQt REQUIRED)

add_executable(netviz netviz.cpp)

target_link_libraries(netviz PRIVATE
  Qt6::Core
  Qt6::Widgets
  Qt6::Network
  Qt6::DBus
  Qt6::Concurrent
  KF6::NetworkManagerQt
)

install(TARGETS netviz RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES netviz.desktop DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/applications)
