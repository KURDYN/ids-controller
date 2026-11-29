package com.ids.ids_controller.api;

import com.ids.ids_controller.service.*;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import java.io.IOException;
import java.util.Map;
import com.ids.ids_controller.security.InputValidation;

@RestController
@RequestMapping("/laboratory")
public class LaboratoryController {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(LaboratoryController.class);
    private final LaboratoryService lab;
    private final BaselineService live;
    public LaboratoryController(LaboratoryService lab, BaselineService live) { this.lab = lab; this.live = live; }
    @GetMapping("/api/profile")
    public Map<String, BaselineService.ProfileEntry> profile() { return lab.profile(); }
    @GetMapping("/api/live-profile")
    public Map<String, BaselineService.ProfileEntry> liveProfile() { return live.snapshotProfile(); }
    @PutMapping("/api/profile")
    public Map<String, BaselineService.ProfileEntry> replace(@RequestBody Map<String, BaselineService.ProfileEntry> p) {
        InputValidation.profile(p);
        lab.replaceProfile(p); return lab.profile();
    }
    @GetMapping("/api/files")
    public Mono<LaboratoryService.FilesList> files() { return Mono.fromCallable(lab::inputs).subscribeOn(Schedulers.boundedElastic()); }
    @PostMapping("/api/train")
    public Mono<LaboratoryService.TrainingResult> train(@RequestBody LaboratoryService.TrainingRequest request) {
        return Mono.fromCallable(() -> lab.train(request)).subscribeOn(Schedulers.boundedElastic());
    }
    @PostMapping("/api/run")
    public Mono<LaboratoryService.RunResult> run(@RequestBody LaboratoryService.RunRequest request) {
        return Mono.fromCallable(() -> lab.run(request)).subscribeOn(Schedulers.boundedElastic());
    }
    @GetMapping("/api/results/{id}/{extension}")
    public Mono<ResponseEntity<Resource>> download(@PathVariable String id, @PathVariable String extension) {
        return Mono.fromCallable(() -> {
            Resource file = new FileSystemResource(lab.result(id, extension));
            return ResponseEntity.ok().contentType("csv".equals(extension) ? MediaType.parseMediaType("text/csv") : MediaType.APPLICATION_JSON)
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"experiment_" + id + "." + extension + "\"")
                    .body(file);
        }).subscribeOn(Schedulers.boundedElastic());
    }
    @ExceptionHandler({IllegalArgumentException.class, IOException.class})
    public ResponseEntity<Map<String,String>> invalid(Exception e) {
        log.warn("Błąd danych laboratoryjnych", e);
        return ResponseEntity.badRequest().body(Map.of("error", "Nieprawidłowe dane lub plik wejściowy. Sprawdź logi kontrolera."));
    }
    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String,String>> busy(IllegalStateException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", e.getMessage() == null ? "Błąd stanu" : e.getMessage()));
    }
}
