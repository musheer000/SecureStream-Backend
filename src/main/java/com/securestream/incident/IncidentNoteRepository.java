package com.securestream.incident;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface IncidentNoteRepository extends JpaRepository<IncidentNote, Long> {
}
