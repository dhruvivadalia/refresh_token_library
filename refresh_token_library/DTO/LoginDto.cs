using FluentValidation;

namespace refresh_token_library.DTO
{
    public class LoginDto
    {
        public string? User_Phone { get; set; } 
        public string? User_Password { get; set; }
    }
    public class LoginValidator : AbstractValidator<LoginDto>
    {
        public LoginValidator()
        {
            RuleFor(x => x.User_Phone)
                .Cascade(CascadeMode.Stop)
                .NotEmpty().WithMessage("Username is required");
            RuleFor(x => x.User_Password)
                .Cascade(CascadeMode.Stop)
                .NotEmpty().WithMessage("Password is required");
        }
    }
}
