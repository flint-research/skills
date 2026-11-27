use anchor_lang::prelude::*;

// Placeholder program ID for this offline input.
declare_id!("11111111111111111111111111111111");

#[program]
pub mod review_example {
    use super::*;

    pub fn check_counter(_ctx: Context<CheckCounter>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CheckCounter<'info> {
    pub authority: Signer<'info>,
    #[account(has_one = authority)]
    pub counter: Account<'info, Counter>,
}

#[account]
pub struct Counter {
    pub authority: Pubkey,
    pub count: u64,
}
