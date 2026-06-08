import re
from enum import Enum
from dataclasses import dataclass
from typing import List, Dict

class StrengthLevel(Enum):
    """Password strength levels"""
    WEAK = "Weak"
    FAIR = "Fair"
    GOOD = "Good"
    STRONG = "Strong"
    VERY_STRONG = "Very Strong"

@dataclass
class PasswordCriteria:
    """Criteria check results"""
    length_sufficient: bool
    has_uppercase: bool
    has_lowercase: bool
    has_numbers: bool
    has_special_chars: bool
    
    def get_met_criteria(self) -> int:
        """Count how many criteria are met"""
        return sum([
            self.length_sufficient,
            self.has_uppercase,
            self.has_lowercase,
            self.has_numbers,
            self.has_special_chars
        ])

@dataclass
class PasswordStrengthResult:
    """Complete assessment result"""
    password: str
    strength_level: StrengthLevel
    score: int  # 0-100
    criteria: PasswordCriteria
    feedback: List[str]
    strength_color: str

class PasswordStrengthAssessor:
    """Assesses password strength based on multiple criteria"""
    
    # Configuration
    MIN_LENGTH = 8
    GOOD_LENGTH = 12
    STRONG_LENGTH = 16
    VERY_STRONG_LENGTH = 20
    
    # Special characters pattern
    SPECIAL_CHARS_PATTERN = r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]'
    
    def assess(self, password: str) -> PasswordStrengthResult:
        """
        Assess password strength and provide detailed feedback
        
        Args:
            password: The password to assess
            
        Returns:
            PasswordStrengthResult with strength level and feedback
        """
        # Check all criteria
        criteria = self._check_criteria(password)
        
        # Calculate score
        score = self._calculate_score(password, criteria)
        
        # Determine strength level
        strength_level = self._determine_strength_level(password, criteria, score)
        
        # Generate feedback
        feedback = self._generate_feedback(criteria, password)
        
        # Get color
        strength_color = self._get_color(strength_level)
        
        return PasswordStrengthResult(
            password="*" * len(password),  # Don't return actual password
            strength_level=strength_level,
            score=score,
            criteria=criteria,
            feedback=feedback,
            strength_color=strength_color
        )
    
    def _check_criteria(self, password: str) -> PasswordCriteria:
        """Check all password criteria"""
        return PasswordCriteria(
            length_sufficient=len(password) >= self.MIN_LENGTH,
            has_uppercase=bool(re.search(r'[A-Z]', password)),
            has_lowercase=bool(re.search(r'[a-z]', password)),
            has_numbers=bool(re.search(r'\d', password)),
            has_special_chars=bool(re.search(self.SPECIAL_CHARS_PATTERN, password))
        )
    
    def _calculate_score(self, password: str, criteria: PasswordCriteria) -> int:
        """
        Calculate password strength score (0-100)
        
        Scoring breakdown:
        - Length: up to 30 points
        - Character variety: up to 40 points
        - Criteria met: up to 30 points
        """
        score = 0
        
        # Length scoring (0-30 points)
        length = len(password)
        if length >= self.VERY_STRONG_LENGTH:
            score += 30
        elif length >= self.STRONG_LENGTH:
            score += 25
        elif length >= self.GOOD_LENGTH:
            score += 20
        elif length >= self.MIN_LENGTH:
            score += 10
        else:
            score += max(0, (length / self.MIN_LENGTH) * 10)
        
        # Character variety (0-40 points)
        variety_bonus = criteria.get_met_criteria() * 8  # 5 criteria × 8 = 40
        score += min(40, variety_bonus)
        
        # Additional criteria met bonus (0-30 points)
        if criteria.has_uppercase:
            score += 6
        if criteria.has_lowercase:
            score += 6
        if criteria.has_numbers:
            score += 6
        if criteria.has_special_chars:
            score += 6
        
        # Cap at 100
        return min(100, score)
    
    def _determine_strength_level(
        self,
        password: str,
        criteria: PasswordCriteria,
        score: int
    ) -> StrengthLevel:
        """Determine password strength level based on criteria and score"""
        
        # Very Strong: 20+ chars and all criteria met and score >= 80
        if (len(password) >= self.VERY_STRONG_LENGTH and
            criteria.get_met_criteria() == 5 and
            score >= 80):
            return StrengthLevel.VERY_STRONG
        
        # Strong: 16+ chars, all criteria met, score >= 70
        if (len(password) >= self.STRONG_LENGTH and
            criteria.get_met_criteria() >= 4 and
            score >= 70):
            return StrengthLevel.STRONG
        
        # Good: 12+ chars, 4 criteria met, score >= 60
        if (len(password) >= self.GOOD_LENGTH and
            criteria.get_met_criteria() >= 4 and
            score >= 60):
            return StrengthLevel.GOOD
        
        # Fair: 8-11 chars, 3 criteria met, score >= 40
        if (len(password) >= self.MIN_LENGTH and
            criteria.get_met_criteria() >= 3 and
            score >= 40):
            return StrengthLevel.FAIR
        
        # Weak: anything below
        return StrengthLevel.WEAK
    
    def _generate_feedback(self, criteria: PasswordCriteria, password: str) -> List[str]:
        """Generate improvement suggestions"""
        feedback = []
        
        if not criteria.length_sufficient:
            feedback.append(f"❌ Password too short. Use at least {self.MIN_LENGTH} characters.")
        elif len(password) < self.GOOD_LENGTH:
            feedback.append(f"⚠️  Consider using at least {self.GOOD_LENGTH} characters for better security.")
        else:
            feedback.append(f"✅ Good length ({len(password)} characters).")
        
        if not criteria.has_uppercase:
            feedback.append("❌ Add uppercase letters (A-Z).")
        else:
            feedback.append("✅ Contains uppercase letters.")
        
        if not criteria.has_lowercase:
            feedback.append("❌ Add lowercase letters (a-z).")
        else:
            feedback.append("✅ Contains lowercase letters.")
        
        if not criteria.has_numbers:
            feedback.append("❌ Add numbers (0-9).")
        else:
            feedback.append("✅ Contains numbers.")
        
        if not criteria.has_special_chars:
            feedback.append("❌ Add special characters (!@#$%^&*).")
        else:
            feedback.append("✅ Contains special characters.")
        
        return feedback
    
    def _get_color(self, strength_level: StrengthLevel) -> str:
        """Get color code for strength level"""
        colors = {
            StrengthLevel.WEAK: "🔴",
            StrengthLevel.FAIR: "🟠",
            StrengthLevel.GOOD: "🟡",
            StrengthLevel.STRONG: "🟢",
            StrengthLevel.VERY_STRONG: "🟢"
        }
        return colors[strength_level]

# Example usage
if __name__ == "__main__":
    assessor = PasswordStrengthAssessor()
    
    test_passwords = [
        "123456",
        "password123",
        "MyPassword123",
        "MyPassword123!@#",
        "C0mpl3x!P@ssw0rd#Secure2024"
    ]
    
    for pwd in test_passwords:
        result = assessor.assess(pwd)
        print(f"\n{'='*60}")
        print(f"Password: {result.password}")
        print(f"Strength: {result.strength_color} {result.strength_level.value}")
        print(f"Score: {result.score}/100")
        print(f"\nCriteria:")
        print(f"  • Length (≥8): {'✅' if result.criteria.length_sufficient else '❌'}")
        print(f"  • Uppercase: {'✅' if result.criteria.has_uppercase else '❌'}")
        print(f"  • Lowercase: {'✅' if result.criteria.has_lowercase else '❌'}")
        print(f"  • Numbers: {'✅' if result.criteria.has_numbers else '❌'}")
        print(f"  • Special Chars: {'✅' if result.criteria.has_special_chars else '❌'}")
        print(f"\nFeedback:")
        for item in result.feedback:
            print(f"  {item}")
