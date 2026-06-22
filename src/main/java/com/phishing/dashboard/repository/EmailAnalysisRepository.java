package com.phishing.dashboard.repository;

import com.phishing.dashboard.model.EmailAnalysis;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface EmailAnalysisRepository extends JpaRepository<EmailAnalysis, Long> {
    List<EmailAnalysis> findAllByOrderByScoreDesc();
    List<EmailAnalysis> findAllByOrderByScoreAsc();
    List<EmailAnalysis> findAllByOrderByTimestampDesc();
    List<EmailAnalysis> findAllByOrderByTimestampAsc();
    List<EmailAnalysis> findByUsernameOrderByTimestampDesc(String username);
}
