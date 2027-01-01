# The D-VNC engine: TigerVNC's client core behind a C interface, for the
# app in ../app. Nothing here needs FLTK.
add_library(dvnc_engine SHARED
  engine.cxx
  keyboard.cxx
  ${CMAKE_SOURCE_DIR}/vncviewer/KeyboardWin32.cxx
  ${CMAKE_SOURCE_DIR}/vncviewer/win32.cxx
  ${CMAKE_SOURCE_DIR}/vncviewer/keysym2ucs.c)
if(HAVE_AUDIO)
  target_sources(dvnc_engine PRIVATE
    ${CMAKE_SOURCE_DIR}/vncviewer/AudioOutput.cxx
    ${CMAKE_SOURCE_DIR}/vncviewer/AudioOutputWin32.cxx)
endif()
target_compile_definitions(dvnc_engine PRIVATE DVNC_BUILD)
target_include_directories(dvnc_engine PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/shim ${CMAKE_SOURCE_DIR}/vncviewer)
target_include_directories(dvnc_engine SYSTEM PRIVATE ${GNUTLS_INCLUDE_DIR})
target_link_libraries(dvnc_engine PRIVATE rfbclient rfb network rdr core
  ${GNUTLS_LIBRARIES} advapi32 winmm ws2_32)
set_target_properties(dvnc_engine PROPERTIES PREFIX "")

# A pretend Raspberry Pi desktop with real TigerVNC encoders and real
# encryption, used by the tests and for trying the app without a Pi.
add_executable(dvnc_testserver testserver.cxx)
target_include_directories(dvnc_testserver SYSTEM PRIVATE ${GNUTLS_INCLUDE_DIR})
target_link_libraries(dvnc_testserver PRIVATE rfbserver rfb network rdr core
  ${GNUTLS_LIBRARIES} ws2_32)

set_target_properties(dvnc_engine dvnc_testserver PROPERTIES CXX_STANDARD 14)
