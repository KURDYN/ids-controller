package com.ids.ids_controller.api;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
@Controller
public class DashboardViewController {
    @GetMapping({"/", "/dashboard"}) public String dashboard() { return "dashboard"; }
    @GetMapping("/sensors") public String sensors() { return "sensors"; }
    @GetMapping("/metadata") public String metadata() { return "metadata"; }
    @GetMapping("/laboratory") public String laboratory() { return "laboratory"; }
}
