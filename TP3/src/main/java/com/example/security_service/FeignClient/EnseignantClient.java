package com.example.security_service.FeignClient;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

import java.util.Map;

@FeignClient(name = "enseignantClient", url = "${enseignant.service.url}")
public interface EnseignantClient {

    @GetMapping("/v1/enseignants/email/{email}")
    Map<String, Object> getByEmail(@PathVariable("email") String email);
}
