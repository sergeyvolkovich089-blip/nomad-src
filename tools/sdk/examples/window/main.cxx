// A window with a button that counts. The desktop draws the document; the
// program changes it and hears of the clicks.
#include <giraffa/display/connection.hxx>
#include <giraffa/display/surface.hxx>
#include <giraffa/ipc/session_transport.hxx>

#include <iostream>
#include <string>

using namespace giraffa;

int main() {
  auto channel = ipc::connect_session("");
  if (!channel) {
    std::cerr << "no desktop\n";
    return 1;
  }
  display::Connection desktop(std::move(channel), ipc::create_session_shm_allocator());
  if (!desktop.handshake("hello-window")) {
    std::cerr << "the desktop does not answer\n";
    return 1;
  }

  display::SurfaceCreateDesc desc;
  desc.width = 320;
  desc.height = 160;
  desc.title = "Hello";
  desc.app_id = "hello-window";
  auto window = desktop.create_surface(desc);
  if (!window) {
    std::cerr << "no window\n";
    return 1;
  }

  bool open = true;
  int clicks = 0;
  display::EventCallbacks on;
  on.on_surface_closed = [&](display::SurfaceId) { open = false; };
  on.on_ui_event = [&](const display::UiEventInfo &event) {
    if (event.kind == protocol::UiEventKind::Click && event.target_id == "count") {
      (void)window->begin_patch().set_text("clicks", std::to_string(++clicks)).send();
      (void)window->commit();
    }
  };
  desktop.set_callbacks(std::move(on));

  (void)window->load_document(
      "<html><body><div class=\"g-app\">"
      "<div class=\"g-title\">Clicks: <span id=\"clicks\">0</span></div>"
      "<button class=\"g-btn\" id=\"count\">Count</button>"
      "</div></body></html>");
  (void)window->commit();

  while (open && desktop.is_open()) {
    (void)desktop.poll_once(-1);
  }
}
