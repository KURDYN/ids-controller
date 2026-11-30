package com.ids.ids_controller;

import com.ids.ids_controller.service.FuzzyService;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FuzzyServiceTest {

    @Test
    void shouldReturnScoreConsistentWithMatlab() {

        FuzzyService fuzzyService = new FuzzyService();

        double score = fuzzyService.analyze(
                3.9682,  // zSyn
                0.0,     // zIcmp
                2.3244,  // zAvgSize
                3.6083,  // zTrafficVolume
                3.9711,  // zFlows
                3.8103   // zPorts
        );

        assertEquals(93.28, score, 0.05);
    }
}